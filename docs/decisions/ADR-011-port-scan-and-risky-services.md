# ADR-011 — Port scan of the local network and the services reported as risky
> **Status:** accepted · **Decision maker:** Gaetano Cardinale · **Date:** 2026-12-11

## Context
ADR-009 put in v0.2 "a TCP connect scan of about 100 common ports, run only on the devices found" and "Telnet, cleartext FTP, RDP, VNC and SMB reported as risky services". It left open which ports, how fast, and how serious each service is.

The scan runs on networks of homes and small offices, where printers, cameras and other small devices can stop answering, or restart, when they get many connections at once.

## Decision
- **Ports.** A list of 99 ports of the program's own (`PortCatalog`): remote access, file sharing, mail, web panels, printers, cameras and video recorders, NAS, smart home, databases, containers, Android debugging, and the industrial protocols found in small plants (Modbus, S7, OPC UA, DNP3, EtherNet/IP). No list of another tool is copied. TCP only: UDP services (SSDP, mDNS, SNMP) come with the discovery by name.
- **Industrial ports only on request** (decided by Gaetano Cardinale after the review of 11/12/2026). Some old PLCs and panels stop on a mere connection, so the 5 industrial ports are tried only with `scan --network --industrial`, and the confirmation then warns about it, even with `--yes`. By default 94 ports are tried, and the confirmation says so.
- **Who is scanned.** Only the devices the sweep found in the authorized range, never the computer running the check. Each address is checked again against the range before the scan.
- **Pace.** At most 8 attempts open on one device at a time (`MaxConnectionsPerDevice`, 1-64), and at most 64 attempts open in the whole run, over every network and both the sweep and the scan. Same timeout as the sweep (500 ms). On the author's network (16 devices) the whole scan, sweep included, took 24 seconds.
- **Time.** A device that drops every attempt costs about 6 seconds, so a large office network can need minutes. The engine's limit of 60 seconds per check would throw the whole result away, so the port checks ask the engine for more time (`ICheck.Timeout`, at most one hour): 2 minutes for the sweep, 10 minutes during which the scan starts devices (`PortScanBudget`), and the time of the devices still running. The devices not started by then are reported as not tried, and what was found is kept.
- **One scan, two checks.** The scan is shared like the sweep. `NET-PORT-001` lists the open ports of each device (inventory, no evidence for GDPR art. 32). `NET-SVC-001` reports the risky services and, when it finds none, counts as a passed check.
- **Severities** (an open port shows that the service answers, not how it is set up):

| Service | Ports | Severity | Confidence | Why |
|---|---|---|---|---|
| Telnet | 23, 2323 | High | Certain | password and session in clear text; the first target of IoT botnets |
| FTP | 21 | Medium | Probable | clear text unless TLS is required, which the open port does not show |
| RDP | 3389 | Medium | Certain | full control of the computer; how ransomware spreads inside a network |
| VNC | 5800, 5900, 5901 | Medium | Certain | screen and keyboard; short passwords, traffic often not encrypted |
| SMB | 139, 445 | Low | Certain | normal on a NAS or a sharing computer, but within reach of ransomware |

| Docker API | 2375 | Critical | Certain | full control of the computer without a password |
| Android debugging (ADB) | 5555 | High | Certain | apps installed without a password; a common botnet target |
| Redis, MongoDB, Elasticsearch, Memcached | 6379, 27017, 9200, 11211 | Medium | Probable | often answer without a password, which the open port does not show |

The last three rows were added by Gaetano Cardinale after the review of 11/12/2026.
- **Incomplete results never pass.** When the device list failed, the port checks fail too, and when every attempt to the ports was stopped on this computer they fail. When the device list is partial, some attempts were stopped or the time ran out, both checks say so; `NET-SVC-001` then fails if it found nothing, because "no risky service" counts as evidence for GDPR art. 32 and must cover every device and port.

## Consequences
- ✅ The first real run found Telnet open on a device of the author's network.
- ⚠️ Severity comes from the port alone. Reading what the services say (greeting, HTTP `Server` header) is the next step; it will lower FTP to Info when TLS is required and give the product and version for the CVE lookup of v1.0.
- ⚠️ Other services that are dangerous when open (MQTT without TLS, Kubelet, WinRM, the industrial protocols) are listed by `NET-PORT-001` but not judged. "Certain" rests on the port number: 2323 is usually Telnet and 5800/5901 usually VNC, but not always.
- ⚠️ A device that drops every attempt (a phone, a computer with a strict firewall) takes the longest: 94 attempts × 500 ms / 8 = about 6 seconds. A device that drops every attempt is not told apart from one with no open port.
- 🔍 Nothing is sent to a port other than a TCP connection that is closed at once: no data, no login.
