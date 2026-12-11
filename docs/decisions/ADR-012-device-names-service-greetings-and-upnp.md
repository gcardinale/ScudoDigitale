# ADR-012 — Names of the devices, greetings of the services, and UPnP read-only
> **Status:** accepted (severities confirmed by Gaetano Cardinale on 11/12/2026) · **Decision maker:** Gaetano Cardinale · **Date:** 2026-12-11

## Context
ADR-009 put in v0.2 the discovery by name (SSDP, mDNS), the reading of service greetings and of the HTTP `Server` header, and UPnP IGD with read-only actions. It also set the rule that every address a check contacts lies inside the authorized range, including the addresses learned from SSDP, mDNS and UPnP `LOCATION`.

SSDP and mDNS normally use multicast groups (239.255.255.250, 224.0.0.251), which are outside any range. A test on the author's network, from Windows, on 11/12/2026:
- SSDP search sent to the multicast group: **no answer**. The answers come from the addresses of the devices, not from the group asked, and the firewall of the system drops them;
- SSDP search sent to each device: the router answered;
- mDNS question for the reverse name, sent to each device: **7 names** (two Macs, a NAS, an iPhone, two printers, an access control reader).

## Decision
- **Each question goes to the device itself, never to a multicast group.** For each device the sweep found, except this computer: one mDNS question (the PTR of its reverse name, with the bit that asks for a unicast answer) to port 5353, and one SSDP search (`ST: upnp:rootdevice`) to port 1900. Only the answers that come from the address asked are kept. Every packet goes to an address of the range, and the answer arrives from the address asked, so the firewall lets it through.
- **UPnP descriptions.** The `LOCATION` of an SSDP answer, and the `controlURL` of a service, are used only when they are `http` addresses whose host is the IPv4 address of the device that sent them (any port). Real devices describe themselves; an address of this computer, of another device, or a host name, which could resolve anywhere, is refused (independent review of the branch). At most 4 descriptions per device (a router may describe its router, its media server and more), 64 KB each, no redirections, no proxy, no DTD.
- **Name and model.** The name is the mDNS host name without `.local`; otherwise the UPnP `friendlyName`, except for the WPS service of Wi-Fi routers, which calls itself "WPS Access Point". The model is the maker and model of the UPnP description. The name is shown next to the address in the titles of the network findings; the model in the evidence of the device.
- **Greetings.** On the open ports of FTP, SSH, Telnet, SMTP, POP3 and IMAP, the first line the service sends is read; nothing is sent. On the open ports of web servers and UPnP (HTTP, HTTP/UPnP, UPnP), one `HEAD / HTTP/1.0` request is sent and only the `Server` header is kept. The text is cleaned (printable characters, at most 120) and shown next to the port in `NET-PORT-001`; the programs and versions it names (`OpenSSH 9.6p1`, `Apache 2.4.41`) are kept for the lookup of known vulnerabilities in v1.0. HTTPS ports are not read in v0.2.
- **UPnP: `NET-UPNP-001`.** For each port forwarding service found (`WANIPConnection:1/2`, `WANPPPConnection:1`), only `GetExternalIPAddress` and `GetGenericPortMappingEntry` are sent, for at most 32 forwarded ports. `AddPortMapping` and `DeletePortMapping` never appear in the code. The severities, confirmed by Gaetano Cardinale:

| Finding | Severity | Confidence | Why |
|---|---|---|---|
| A router forwards ports on request (once per router, even when it offers several services) | Medium | Certain when it shows at least one forwarded port; Probable otherwise, because some routers answer the queries and still refuse to open ports, which read-only queries cannot tell | any program on the network, malware included, can open a port from the internet without a password |
| A forwarded port to a risky service of ADR-011 (Telnet, FTP, RDP, VNC, SMB, Docker, ADB, databases) | High | Certain | the service is reachable from the internet |
| Another forwarded port | Medium | Certain | a device is reachable from the internet |
| The router's address on the internet is not public (private, or shared by the provider, 100.64.0.0/10) | Low, for the router and its ports | Certain | what it forwards may not be reachable from the internet |
| A forwarding that is disabled | Info | Certain | it is not active |

  No router offering the service is a passed check; when the list of devices is partial, some devices were not asked because the time ran out, or a device answered the search without its description being read (no answer in time, an error, too many descriptions, an address that is not its own, a search stopped on this computer), the check fails instead of passing, as `NET-SVC-001` does (ADR-011). The list of forwarded ports ends only when the router answers "no such entry" (UPnP errors 713 and 714); an entry that cannot be read is skipped and counted, and a list stopped by a timeout or another error is said in the evidence, because a forward to a risky service may follow.
- **Names only decorate.** The checks that show names (`NET-DISC-001`, `NET-PORT-001`, `NET-SVC-001`) fall back to the bare addresses when asking the names fails: the evidence for GDPR art. 32 does not depend on them.
- **Time.** The names are asked once per run, shared by the checks, side by side with the port scan, with the same budget of 10 minutes for starting devices. The checks ask the engine for the time they need (`ICheck.Timeout`): the sweep, the budget, and the questions of the last devices; for UPnP, also 33 queries to the router.
- **The confirmation says what is sent.** "No data is sent" is no longer true: the confirmation now says that greetings are read, web servers are asked for their headers, devices for their names and routers for their forwarded ports, and that no password is tried and nothing is changed.

## Consequences
- ✅ Names, models and versions turn a list of addresses into a list of recognizable devices, and the versions are ready for CVE matching.
- ✅ Every packet stays inside the authorized range, which a test pins for every check.
- ⚠️ A router that answers SSDP only on the multicast group is not seen, and `NET-UPNP-001` would pass on it. The routers tried answer searches sent to them (miniupnpd does).
- ⚠️ Windows computers do not answer mDNS questions sent to them: on the author's network three Windows computers had no name. NetBIOS names come after v1.0.
- ⚠️ A shared run (sweep, port scan, names) started by one check goes on, and is reused by the others, even if the computer leaves the network meanwhile: see ADR-009.
- ⚠️ Whether FTP requires TLS is not checked: it would need a command (`FEAT`), not only the greeting.
- ⚠️ A greeting may contain text written by the owner of the device (a Telnet banner with a company name, a serial number). It goes only into the report of the person running the check.
