# Checks.Network — status

- **Content:** LAN discovery, ports, services, UPnP
- **Release:** v0.2 (content fixed by [ADR-009](../../docs/decisions/ADR-009-local-network-scope-and-v0.2-content.md))
- **Status:** 🟡 in progress, on branch `feature/v0.2-network`
- **Test coverage:** 100% lines, 100% branches (100 tests, 09/12/2026)

## Done
- `LocalNetworkScopeGuard` (09/12/2026). It authorizes a `Network` target only when it is a private IPv4 range of at most `/22` that lies inside the network of an adapter that is up and is not loopback, tunnel or PPP. The adapters are read again at every check.
- `Ipv4Range`: reads a range strictly (no leading zeros, no host bits set, `\A…\z`), plus containment and the RFC 1918 test.
- `SystemLocalSubnetSource`: reads the adapters through `NetworkInterface` on all 3 systems and sends nothing on the network.
- Counter-checks: 17 mutations. The first round had 15, all red. The independent review of 09/12 then found 2 that stayed green: containment without the prefix comparison, and 10/7 instead of 10/8. Tests now catch both.

## To do (v0.2, in this order)
1. Wire the guard into the CLI. It replaces `PassiveOnlyScopeGuard` only for `Network` targets; other targets are still refused. Add `scudo scan --network [range]`; when no range is given, suggest the network of the active adapter.
2. Shared analysis of the network per run (like `EmailDomainInspector`): discovery through TCP connect, then the ARP table (Windows `GetIpNetTable2` / Linux `/proc/net/arp` / macOS `arp -an`, behind an interface), SSDP, mDNS. Produce an Info finding per device with IP, MAC, vendor (OUI) and name.
3. TCP connect scan of about 100 ports on the devices found, with a concurrency limit and timeouts.
4. Service greetings (FTP, SSH, Telnet) and the HTTP `Server` header, saved as structured product and version for the CVE lookup of v1.0.
5. Risky services: Telnet, cleartext FTP, RDP, VNC, SMB.
6. UPnP IGD with read-only actions only: whether port mapping is allowed, the forwarded ports, the public IP.
- **Every address a check contacts must lie inside the authorized range**, including those learned from SSDP, mDNS and UPnP `LOCATION` (ADR-009). Pin it with a test per check.
- The CLI caps the **total** of the declared `Network` targets at 1024 addresses and merges overlapping ranges (the guard limits each target only).
- **VPNs** (decided 09/12, ADR-009): with `--network` the CLI shows the name of the adapter whose network will be checked and asks for confirmation, with an explicit warning when the name looks like a VPN (for example Fortinet, OpenVPN, TAP, WireGuard, AnyConnect, VPN). The adapter name and description have to be added to what `ILocalSubnetSource` returns.
- Every check provides a localized `Title` in English and Italian (ADR-005).
- The report states the limits listed in ADR-009: most VPNs are not recognized; an attached network is not necessarily the user's own (hotel or client Wi-Fi); a network larger than 1024 addresses needs several runs.

## Later (after v1.0)
SMBv1, VNC without a password, NetBIOS, ping sweep, router models with factory credentials.
