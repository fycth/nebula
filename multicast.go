package nebula

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/overlay/tio"
)

// Immutable after startup. A nil table leaves legacy routing untouched.
type multicastTable map[netip.Addr]multicastGroup
type multicastGroup struct {
	ports map[uint16]bool
	peers []netip.Addr
}

func parseMulticast(c *config.C, cs *CertState) (multicastTable, error) {
	if !c.GetBool("multicast.enabled", false) || c.GetBool("tun.drop_multicast", false) {
		return nil, nil
	}
	groups, ok := c.Get("multicast.groups").([]any)
	if !ok || len(groups) == 0 {
		return nil, fmt.Errorf("multicast.groups must be a non-empty list")
	}
	table := make(multicastTable)
	for i, raw := range groups {
		g, _ := raw.(map[string]any)
		addr, err := netip.ParseAddr(fmt.Sprint(g["address"]))
		if err != nil || !addr.Is4() || !addr.IsMulticast() {
			return nil, fmt.Errorf("multicast.groups[%d].address must be an IPv4 multicast address", i)
		}
		if _, ok := table[addr]; ok {
			return nil, fmt.Errorf("duplicate multicast group %s", addr)
		}
		ports, _ := g["ports"].([]any)
		peers, _ := g["peers"].([]any)
		if len(ports) == 0 || len(peers) == 0 || len(peers) > 64 {
			return nil, fmt.Errorf("multicast group %s requires a ports list and 1-64 peers", addr)
		}
		group := multicastGroup{ports: make(map[uint16]bool)}
		for _, v := range ports {
			p, ok := v.(int)
			if !ok || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid multicast port %v for %s", v, addr)
			}
			group.ports[uint16(p)] = true
		}
		for _, v := range peers {
			peer, err := netip.ParseAddr(fmt.Sprint(v))
			if err != nil || !peer.Is4() || !peer.IsGlobalUnicast() || !cs.myVpnNetworksTable.Contains(peer) || cs.myVpnBroadcastAddrsTable.Contains(peer) {
				return nil, fmt.Errorf("invalid multicast peer %v for %s", v, addr)
			}
			if !cs.myVpnAddrsTable.Contains(peer) && !slices.Contains(group.peers, peer) {
				group.peers = append(group.peers, peer)
			}
		}
		table[addr] = group
	}
	return table, nil
}

func (m multicastTable) recipients(addr netip.Addr, port uint16, fp *firewall.ParsedPacket) []netip.Addr {
	if fp.Protocol != iputil.IPProtocolUDP || fp.FragAny {
		return nil
	}
	g := m[addr]
	if !g.ports[port] {
		return nil
	}
	return g.peers
}

// Match the authenticated peer and firewall rules for every copy. A synthetic
// outbound peer address must never create or reuse a unicast conntrack entry.
func (f *Interface) allowMulticast(fp firewall.Packet, incoming bool, h *HostInfo) bool {
	if !slices.Contains(h.vpnAddrs, fp.RemoteAddr) {
		return false
	}
	rules := f.firewall.OutRules
	if incoming {
		rules = f.firewall.InRules
	}
	return rules.match(fp, incoming, h.ConnectionState.peerCert, f.pki.GetCAPool())
}

func (f *Interface) sendMulticast(pkt tio.Packet, fp *firewall.ParsedPacket, nb []byte, b *batch.SendBatch) {
	peers := f.multicast.recipients(fp.RemoteAddr, fp.RemotePort, fp)
	if len(peers) == 0 || !f.myVpnAddrsTable.Contains(fp.LocalAddr) {
		return
	}
	// Segmentation can modify the borrowed buffer, so fan out each segment in turn.
	err := tio.SegmentSuperpacket(pkt, func(seg []byte) error {
		for _, peer := range peers {
			policy := fp.Packet
			policy.RemoteAddr = peer
			h, ready := f.getOrHandshakeNoRouting(peer, func(hh *HandshakeHostInfo) {
				hh.cachePacket(f.l, header.Message, 0, seg, func(t header.MessageType, st header.MessageSubType, h *HostInfo, p, nonce, out []byte) {
					if f.allowMulticast(policy, false, h) {
						f.sendNoMetrics(t, st, h.ConnectionState, h, netip.AddrPort{}, p, nonce, out, 0)
					}
				}, f.cachedPacketMetrics)
			})
			if ready && f.allowMulticast(policy, false, h) {
				f.sendInsideMessage(h, tio.Packet{Bytes: seg}, nb, b)
			}
		}
		return nil
	})
	if err != nil {
		f.l.Debug("Failed to segment multicast packet", "error", err)
	}
}
