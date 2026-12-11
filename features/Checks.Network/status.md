# Checks.Network — status

- **Content:** LAN discovery, ports, services, UPnP
- **Release:** v0.2 (content fixed by [ADR-009](../../docs/decisions/ADR-009-local-network-scope-and-v0.2-content.md))
- **Status:** 🟡 in progress, on branch `feature/v0.2-network`
- **Test coverage:** 100% lines, 100% branches (100 tests, 09/12/2026)

## Done
- `LocalNetworkScopeGuard` (09/12/2026). It authorizes a `Network` target only when it is a private IPv4 range of at most `/22` that lies inside the network of an adapter that is up and is not loopback, tunnel or PPP. The adapters are read again at every check.
- `Ipv4Range`: reads a range strictly (no leading zeros, no host bits set, `\A…\z`), plus containment and the RFC 1918 test.
- `SystemLocalSubnetSource`: reads the adapters through `NetworkInterface` on all 3 systems and sends nothing on the network.
- `ILocalSubnetSource.GetNetworks()` returns each network once per adapter attached to it, with the adapter's name and description (`LocalNetwork`): a VPN with the same range as the Wi-Fi is not hidden behind it (review of 11/12/2026). And `LocalNetwork.LooksLikeVpn` recognizes the names VPN clients give their adapters (Fortinet, OpenVPN/TAP, WireGuard/Wintun, AnyConnect, GlobalProtect, Tailscale, names ending in "vpn" such as ProtonVPN, "Tunnel", `tun`/`utun`/`wg`/`tailscale0`...) (11/12/2026).
- `Ipv4Range.MergeOverlapping`: drops the ranges inside another one, so the sizes can be added up (11/12/2026).
- Wired into the CLI (11/12/2026): see `features/Cli/status.md`.
- Counter-checks: 17 mutations. The first round had 15, all red. The independent review of 09/12 then found 2 that stayed green: containment without the prefix comparison, and 10/7 instead of 10/8. Tests now catch both.

## To do (v0.2, in this order)
1. Shared analysis of the network per run (like `EmailDomainInspector`): discovery through TCP connect, then the ARP table (Windows `GetIpNetTable2` / Linux `/proc/net/arp` / macOS `arp -an`, behind an interface), SSDP, mDNS. Produce an Info finding per device with IP, MAC, vendor (OUI) and name.
2. TCP connect scan of about 100 ports on the devices found, with a concurrency limit and timeouts.
3. Service greetings (FTP, SSH, Telnet) and the HTTP `Server` header, saved as structured product and version for the CVE lookup of v1.0.
4. Risky services: Telnet, cleartext FTP, RDP, VNC, SMB.
5. UPnP IGD with read-only actions only: whether port mapping is allowed, the forwarded ports, the public IP.
- **Every address a check contacts must lie inside the authorized range**, including those learned from SSDP, mDNS and UPnP `LOCATION` (ADR-009). Pin it with a test per check.
- Every check provides a localized `Title` in English and Italian (ADR-005).
- The network checks are handed to the CLI through `CliServices.CreateNetworkChecks` (today `null`: no check yet).

## Later (after v1.0)
SMBv1, VNC without a password, NetBIOS, ping sweep, router models with factory credentials, reading the routing table so that a VPN routing only part of the network is seen (ADR-009).
