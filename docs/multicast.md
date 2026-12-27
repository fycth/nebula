# DLNA discovery over Nebula

Run a multicast-capable build on each participating host. Put the same top-level
section on the client and media server, substituting their Nebula IPv4 addresses.
Restart Nebula on both hosts. Leave `tun.drop_multicast` false. Setting it true
disables this feature even when `multicast.enabled` is true.

```yaml
multicast:
  enabled: true
  groups:
    - address: 239.255.255.250
      ports: [1900]
      peers: [10.0.0.10, 10.0.0.11]
```

Each group lists allowed UDP destination ports and up to 64 peer addresses.
List each group once. Include each participant so both ends accept each other's
packets. Nebula skips its own addresses and duplicate peers. Each additional
recipient costs one encrypted copy and can trigger a handshake. Membership is
static. There is no IGMP discovery or forwarding to a physical LAN.

## Select the interface

Configure the applications to send and join the SSDP group on the Nebula
interface. The server should advertise a LOCATION URL reachable from the client,
usually using its Nebula address. Nebula preserves the full datagram including
the source, group destination and TTL. It does not rewrite URLs.

Nebula leaves OS routes unchanged. For example, on Linux, if the application
uses the default route for multicast, check `ip route get 239.255.255.250`.
To direct this group's traffic to nebula1 on the client, use the actual device
name and client address in the following command.

```sh
sudo ip route add 239.255.255.250/32 dev nebula1 src 10.0.0.10
```

This changes SSDP routing for other applications too. Remove the route with
`sudo ip route del 239.255.255.250/32 dev nebula1`. Applications bound to a
physical interface may ignore the route.

## Firewall

Allow UDP destination port 1900 between the participating hosts. For example,
if both certificates have the group `media`, merge these rules into the
existing firewall lists.

```yaml
firewall:
  outbound:
    - {proto: udp, port: 1900, group: media}
  inbound:
    - {proto: udp, port: 1900, group: media, local_cidr: 239.255.255.250/32}
```

Outbound CIDR rules match each peer's VPN address. Inbound local CIDR rules
match the multicast destination. Only locally assigned sources and authenticated
sender VPN addresses are eligible. Multicast uses no connection tracking.
Allow unicast discovery replies separately from the server to the client's
UDP search source port (often ephemeral), and allow the server's TCP control
and media ports. Check host firewalls as well.

Use `tcpdump -ni nebula1 udp port 1900` on both hosts to check for M-SEARCH,
NOTIFY and replies. If discovery works but playback fails, verify access to the
advertised URL and media ports.

When enabled, multicast handling takes precedence over unsafe routes. Unlisted
groups, unlisted destination ports, fragments and non-UDP packets are dropped.
When disabled, Nebula retains the existing routing and firewall behavior.
