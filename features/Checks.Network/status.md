# Checks.Network — status

- **Content:** LAN discovery, ports, services, UPnP
- **Release:** v0.2 (content fixed by [ADR-009](../../docs/decisions/ADR-009-local-network-scope-and-v0.2-content.md))
- **Status:** 🟡 in progress, on branch `feature/v0.2-network`
- **Test coverage:** 100% lines, 97% branches (270 tests, 11/12/2026). The branches left are the other systems' ways of reading the ARP table, run by the CI on Linux and macOS.

## Done
- `LocalNetworkScopeGuard` (09/12/2026). It authorizes a `Network` target only when it is a private IPv4 range of at most `/22` that lies inside the network of an adapter that is up and is not loopback, tunnel or PPP. The adapters are read again at every check.
- `Ipv4Range`: reads a range strictly (no leading zeros, no host bits set, `\A…\z`), plus containment and the RFC 1918 test.
- `SystemLocalSubnetSource`: reads the adapters through `NetworkInterface` on all 3 systems and sends nothing on the network.
- `ILocalSubnetSource.GetNetworks()` returns each network once per adapter attached to it, with the adapter's name and description (`LocalNetwork`): a VPN with the same range as the Wi-Fi is not hidden behind it (review of 11/12/2026). And `LocalNetwork.LooksLikeVpn` recognizes the names VPN clients give their adapters (Fortinet, OpenVPN/TAP, WireGuard/Wintun, AnyConnect, GlobalProtect, Tailscale, names ending in "vpn" such as ProtonVPN, "Tunnel", `tun`/`utun`/`wg`/`tailscale0`...) (11/12/2026).
- `Ipv4Range.MergeOverlapping`: drops the ranges inside another one, so the sizes can be added up (11/12/2026).
- Wired into the CLI (11/12/2026): see `features/Cli/status.md`.
- **`NET-DISC-001` device discovery (11/12/2026)**, the first active check. `NetworkInspector` sweeps each network once per run, shared by the checks like `EmailDomainInspector`: one TCP connection attempt (port 80, 500 ms, at most 64 at a time) to every host address of the confirmed range and to nothing else, never to this computer's own addresses; then it waits 1 s and reads the ARP table the attempts have filled. A refusal counts as an answer: the device is there. No privileges and no raw packets. The ARP table comes from `/proc/net/arp` on Linux and from the `arp` program on Windows (`System32\arp.exe -a`, any language) and macOS (`/usr/sbin/arp -an`), always by full path (`SystemNeighborSource`, parsed by `NeighborTable`: whole words only, unicast only, private "randomized" addresses recognized). If the table cannot be read, the devices that answered are still listed with a finding saying the list is incomplete; if nobody answered either, the check fails and says why. One Info finding per device: IP, hardware address, whether it answered; this computer listed as such.
- The report orders IPv4 targets by number (`FindingPrioritizer`), so `192.168.0.2` comes before `192.168.0.10`.
- First real run on the author's home network (11/12/2026): 13 devices plus this computer in about 7 seconds, the same 14 addresses on a second run, two phones with randomized addresses.
- Counter-checks of discovery: 38 mutations, all red. Two were green at first and showed gaps in the tests, not in the code: a letter glued in front of the IP address, and the order of addresses against names (the mutation changed one side only); both are now pinned.
- **Independent review of `NET-DISC-001` (11/12/2026)**, nothing contacts an address outside the range; fixed: (1) the ARP table is read every 128 addresses and at the end, and the reads are merged, because the systems drop old entries as the table grows (Linux above 512) and a single read at the end of a `/22` lost the devices found first; (2) an attempt stopped on this computer (firewall, antivirus, no resources) is `Blocked`, not "no answer": if all are, the check fails and says so instead of reporting an empty network, if some are, the list is marked incomplete; (3) the sweep is stopped when every check waiting for it gives up (cancel, engine timeout), so no attempt is sent for a run nobody follows; (4) the check is an inventory (`ICheck.IsInventory`) and does not count as evidence for GDPR art. 32; Linux entries not completed by the kernel (flags without 0x2) are not listed; "seen on the network in the last few minutes"; the "incomplete" note comes first in the report (ranges ordered before their addresses); system error messages replaced by a localized one; a deterministic prober test instead of a 1-tick timeout. 21 counter-checks, all red.
- **Makers of the devices (11/12/2026, [ADR-010](../../docs/decisions/ADR-010-device-makers-downloaded-on-request.md))**: `VendorDirectory` names the maker from the first 24, 28 or 36 bits of the hardware address (longest prefix wins; randomized addresses have none). The list comes from the three IEEE lists through `scudo db update` (`VendorRegistry`: download, CSV reading, one compact `vendors.tsv` in the data folder, written to a temporary file and moved, so a failure keeps the previous list). Without it, `NET-DISC-001` adds one finding saying how to get it. Tried on the real IEEE MA-L list: 40,127 makers read in 0.14 s, 1.3 MB saved, loaded in 0.06 s; Vodafone, Konica Minolta, HP and Apple recognized on the author's network. 20 counter-checks, all red.
- Known limit: when two adapters share the range, the ARP entries of both are listed, while the attempts leave through one route.
- Counter-checks of the guard: 17 mutations. The first round had 15, all red. The independent review of 09/12 then found 2 that stayed green: containment without the prefix comparison, and 10/7 instead of 10/8. Tests now catch both.

## To do (v0.2, in this order)
1. Discovery, what is left: name from SSDP and mDNS.
2. TCP connect scan of about 100 ports on the devices found, with a concurrency limit and timeouts.
3. Service greetings (FTP, SSH, Telnet) and the HTTP `Server` header, saved as structured product and version for the CVE lookup of v1.0.
4. Risky services: Telnet, cleartext FTP, RDP, VNC, SMB.
5. UPnP IGD with read-only actions only: whether port mapping is allowed, the forwarded ports, the public IP.
- **Every address a check contacts must lie inside the authorized range**, including those learned from SSDP, mDNS and UPnP `LOCATION` (ADR-009). Pin it with a test per check.
- Every check provides a localized `Title` in English and Italian (ADR-005).
- The network checks are handed to the CLI through `CliServices.CreateNetworkChecks` (`NetworkChecks.Create`).

## Later (after v1.0)
SMBv1, VNC without a password, NetBIOS, ping sweep, router models with factory credentials, reading the routing table so that a VPN routing only part of the network is seen (ADR-009).
