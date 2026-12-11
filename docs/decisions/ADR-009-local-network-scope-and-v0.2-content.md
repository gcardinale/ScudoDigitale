# ADR-009 — What counts as "the local network", and what v0.2 contains
> **Status:** accepted · **Decision maker:** Gaetano Cardinale · **Date:** 2026-12-09

## Context
v0.2 adds the first active checks: `Checks.Network` connects to devices on the network. ADR-004 allows active checks only on the "local network of this computer", but did not say how the program recognizes it. In v0.1 the CLI used `PassiveOnlyScopeGuard`, which refuses every active check.

The rule decides what the program will probe. If it is too loose, a user can scan a network that is not theirs, such as a large company network, the network of the internet provider, or the office network reached through a VPN. If it is too strict, the tool is no use at home.

The roadmap also put CVE matching (the `Vulnerabilities` module: NVD, CISA KEV, EPSS, OSV) into v0.2. As of 09/12/2026 that module has not been started, and v1.0 is due by 15/12/2026, with wireless (v0.3) still to do in between.

## Options considered
### 1. Recognizing the local network
- **A — Any private range** (RFC 1918). Simple, but it accepts a `10.0.0.0/8` company network or an office network reached through a VPN.
- **B — Only the networks of the computer's adapters, at any size.** Closer to "local", but a computer on a `/16` company network could scan 65,536 addresses.
- **C — A range that is private, at most `/22`, and inside the network of an adapter that is up and is not loopback, tunnel or point-to-point.** It is read again at every check, so a laptop that changes network cannot start probing again the network it has left. Known limit (independent review of the branch, December 2026): the sweep, the port scan and the names are shared runs, started by the first check that needs them and reused by the others; a run already started goes on until it ends (at most about 12 minutes) even if the laptop leaves the network meanwhile. Reading the networks again before each device was judged not worth it in v0.2: changing network halfway through a scan is rare, and the packets for a range that is no longer attached go to the router of the new network, which normally does not route a private range that is not its own. If the new network uses the same range, the guard would accept it at the next check anyway.

### 2. CVE matching
- **A — In v0.2**, together with the network checks.
- **B — In v1.0.** v0.2 already records each service's product and version in a structured form, and the CVE lookup is built on it later.

## Decision
**1C and 2B** (decided by Gaetano Cardinale on 09/12/2026).
- `LocalNetworkScopeGuard` authorizes a `Network` target only when all of these hold:
  - it is a plain IPv4 range: four decimal octets, no leading zeros, no host bits set;
  - it lies inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16;
  - it is no larger than `/22` (1,024 addresses);
  - it lies entirely inside the network of an adapter that is up and is not loopback, tunnel or PPP.
- These are refused: carrier-grade NAT (100.64.0.0/10, which is the provider's network), link-local addresses, public ranges, IPv6, and any other kind of target. Domains still need their own proof of ownership.
- v0.2 content:
  - discovery without privileges: TCP connect, then the system's ARP table, SSDP and mDNS;
  - a TCP connect scan of about 100 common ports, run only on the devices found;
  - reading service greetings and the HTTP `Server` header;
  - Telnet, cleartext FTP, RDP, VNC and SMB reported as risky services;
  - UPnP IGD, using read-only actions only: whether port mapping is allowed, the forwarded ports, and the public IP as the router reports it.
- Moved after v1.0: SMBv1 detection, VNC without a password, NetBIOS, ping sweep, and router models with factory credentials.
- CVE matching arrives in v1.0. It looks up NVD by CPE, keeps a local SQLite cache and adds KEV and EPSS, and it runs only where the version is certain.

## Consequences
- ✅ An active check cannot reach a network the computer is not attached to, even if the user types it, and a single target cannot be larger than `/22`.
- ⚠️ The `/22` limit applies to each target. Several targets can still add up to a large network (64 × `/22` = a whole `/16`), so the CLI must also cap the total of the declared `Network` targets and merge overlapping ones. Added after the independent review of 09/12/2026.
- ⚠️ "Attached" is not the same as "the user's own": the rule also accepts the Wi-Fi of a hotel or of a client's office. The operator's declaration in the report is what covers this, and the report text must say so.
- ✅ No privileges, raw packets or native libraries: the adapters are read through `NetworkInterface`, which .NET implements on Windows, Linux and macOS.
- ⚠️ **Most VPNs on Windows are not recognized.** On 09/12/2026 the FortiClient adapters reported `Ethernet`, and OpenVPN TAP is expected to do the same. WireGuard reports a type that .NET does not name. Only Windows' built-in VPNs report `Tunnel` or `Ppp`. A network reached through such a VPN, such as the office network, is therefore authorized by the guard alone. Gaetano Cardinale decided on 09/12/2026 to close the gap in the CLI. `--network` shows the name of the adapter whose network is about to be checked (for example "Fortinet SSL VPN Virtual Ethernet Adapter") and asks the operator to confirm it. It warns explicitly when that name looks like a VPN. The range limit and the operator's declaration still apply.
- ⚠️ Found by the independent review of 11/12/2026 and closed in the CLI:
  - a VPN adapter can have the same range as the Wi-Fi (an office LAN on `192.168.1.0/24` is common). The command therefore lists **every** adapter whose network overlaps the range to check, including one that holds only part of it (a VPN on a `/25` of the home `/24`), and warns if any of them looks like a VPN;
  - the question can wait a long time, so the adapters are read again after the answer: if they changed (a VPN came up, an adapter went away), nothing runs.
- ⚠️ **Routes are not looked at.** The guard and the command see the networks of the adapters' addresses, not the routing table. A VPN that pushes a route for part of the home network without an address in it is invisible to both. Reading the routes needs one implementation per system and is left after v1.0; the report says so.
- ⚠️ The adapters of local virtual machines (WSL and Hyper-V `vEthernet`, VirtualBox Host-Only) are authorized. They are the user's own VMs, so this is accepted.
- 🔍 The guard authorizes the declared target, but the engine does not stop a check from contacting other addresses. Every network check must verify that each address it contacts lies inside the authorized range. This matters most for SSDP, mDNS and UPnP, which follow `LOCATION` URLs and announced addresses that can point anywhere.
- ⚠️ A network larger than 1024 addresses cannot be checked in one run: it has to be split and checked in several runs.
- ⚠️ v0.2 shows what is on the network but not yet its CVEs. The roadmap goal "at least one linked CVE" moves to v1.0.
- 🔍 Read-only UPnP actions (`GetExternalIPAddress`, `GetGenericPortMappingEntry`) are queries, not changes. `AddPortMapping` and `DeletePortMapping` must never appear in the code, and code review checks this.
