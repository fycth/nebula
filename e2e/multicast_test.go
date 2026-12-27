//go:build e2e_testing

package e2e

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
)

func TestMulticastDiscovery(t *testing.T) {
	ca, _, key, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, nil)
	group := netip.MustParseAddr("239.255.255.250")
	configFor := func(ports ...any) m {
		return m{"multicast": m{
			"enabled": true,
			"groups": []any{m{
				"address": group.String(),
				"ports":   ports,
				"peers":   []any{"10.128.0.1", "10.128.0.2", "10.128.0.3"},
			}},
		}}
	}
	// Only the sender permits 1901. Only the receivers permit 1902.
	a, an, au, _ := newSimpleServer(cert.Version1, ca, key, "a", "10.128.0.1/24", configFor(1900, 1901))
	b, bn, bu, _ := newSimpleServer(cert.Version1, ca, key, "b", "10.128.0.2/24", configFor(1900, 1902))
	c, cn, cu, _ := newSimpleServer(cert.Version1, ca, key, "c", "10.128.0.3/24", configFor(1900, 1902))
	src, dst := an[0].Addr(), bn[0].Addr()
	a.InjectLightHouseAddr(dst, bu)
	b.InjectLightHouseAddr(src, au)
	a.InjectLightHouseAddr(cn[0].Addr(), cu)
	c.InjectLightHouseAddr(src, au)
	c.Start()
	a.Start()
	b.Start()
	t.Cleanup(func() { a.Stop(); b.Stop(); c.Stop() })
	r := router.NewR(t, a, b, c)
	// Exercise both the handshake cache and the established tunnel.
	for _, msg := range []string{"M-SEARCH * HTTP/1.1", "NOTIFY * HTTP/1.1"} {
		a.InjectTunPacket(BuildTunUDPPacket(group, 1901, src, 45678, []byte("wrong port")))
		a.InjectTunPacket(BuildTunUDPPacket(group, 1902, src, 45678, []byte("outbound denied")))
		a.InjectTunPacket(BuildTunUDPPacket(group, 1900, src, 45678, []byte(msg)))
		assertUdpPacket(t, []byte(msg), r.RouteForAllUntilTxTun(b), src, group, 45678, 1900)
		assertUdpPacket(t, []byte(msg), r.RouteForAllUntilTxTun(c), src, group, 45678, 1900)
	}
	b.InjectTunPacket(BuildTunUDPPacket(src, 45678, dst, 1900, []byte("reply")))
	assertUdpPacket(t, []byte("reply"), r.RouteForAllUntilTxTun(a), dst, src, 1900, 45678)
}
