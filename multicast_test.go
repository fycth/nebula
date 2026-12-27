package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/require"
)

func TestMulticastConfig(t *testing.T) {
	cs := &CertState{myVpnNetworksTable: new(bart.Lite), myVpnAddrsTable: new(bart.Lite), myVpnBroadcastAddrsTable: new(bart.Lite)}
	cs.myVpnNetworksTable.Insert(netip.MustParsePrefix("10.0.0.0/24"))
	cs.myVpnAddrsTable.Insert(netip.MustParsePrefix("10.0.0.1/32"))
	cs.myVpnBroadcastAddrsTable.Insert(netip.MustParsePrefix("10.0.0.255/32"))
	c := config.NewC(nil)
	table, err := parseMulticast(c, cs)
	require.NoError(t, err)
	require.Nil(t, table)
	require.NoError(t, c.LoadString(`multicast:
  enabled: true
  groups:
    - address: 239.255.255.250
      ports: [1900]
      peers: [10.0.0.1, 10.0.0.2, 10.0.0.2]`))
	table, err = parseMulticast(c, cs)
	require.NoError(t, err)
	addr := netip.MustParseAddr("239.255.255.250")
	fp := &firewall.ParsedPacket{}
	fp.Protocol = iputil.IPProtocolUDP
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, table.recipients(addr, 1900, fp))
	require.Empty(t, table.recipients(addr, 1901, fp))
	require.Empty(t, table.recipients(netip.MustParseAddr("224.0.0.1"), 1900, fp))
	fp.FragAny = true
	require.Empty(t, table.recipients(addr, 1900, fp))
	fp.FragAny = false
	fp.Protocol = iputil.IPProtocolTCP
	require.Empty(t, table.recipients(addr, 1900, fp))
	mc := c.GetMap("multicast", nil)
	g := mc["groups"].([]any)[0].(m)
	for k, values := range map[string][]any{"address": {"::1", "10.0.0.1", "ff02::1"}, "ports": {nil, 1900, []any{0}, []any{65536}}, "peers": {nil, []any{"10.0.0.255"}, []any{"192.168.1.1"}, []any{"239.1.1.1"}, make([]any, 65)}} {
		old := g[k]
		for _, v := range values {
			g[k] = v
			_, err = parseMulticast(c, cs)
			require.Error(t, err, "%s=%v", k, v)
		}
		g[k] = old
	}
	mc["groups"] = []any{g, g}
	_, err = parseMulticast(c, cs)
	require.Error(t, err)
	c.Settings["tun"] = m{"drop_multicast": true}
	table, err = parseMulticast(c, cs)
	require.NoError(t, err)
	require.Nil(t, table)
}

func TestMulticastPolicy(t *testing.T) {
	peer := netip.MustParseAddr("10.0.0.2")
	c := dummyCert{name: "media", networks: []netip.Prefix{netip.PrefixFrom(peer, 24)}}
	h := &HostInfo{vpnAddrs: []netip.Addr{peer}, ConnectionState: &ConnectionState{peerCert: &cert.CachedCertificate{Certificate: &c}}}
	fw := NewFirewall(test.NewLogger(), time.Second, time.Minute, time.Hour, &c)
	f := &Interface{firewall: fw, pki: &PKI{}}
	f.pki.caPool.Store(cert.NewCAPool())
	p := firewall.Packet{LocalAddr: netip.MustParseAddr("239.255.255.250"), RemoteAddr: peer, LocalPort: 1900, Protocol: iputil.IPProtocolUDP}
	require.False(t, f.allowMulticast(p, true, h))
	require.NoError(t, fw.AddRule(true, iputil.IPProtocolUDP, 1900, 1900, nil, "media", "", "239.255.255.250/32", "", ""))
	require.True(t, f.allowMulticast(p, true, h))
	require.False(t, f.allowMulticast(p, false, h))
	p.RemoteAddr = netip.MustParseAddr("10.0.0.3")
	require.False(t, f.allowMulticast(p, true, h))
}
