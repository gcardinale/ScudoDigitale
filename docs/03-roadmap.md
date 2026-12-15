# 03 — Roadmap (accelerated)

> Goal: **a downloadable beta 0.1 on Tuesday 1 December 2026** (latest Friday 4 December), then **v1.0 by 15 December 2026** at the latest.
> How: the contracts in `ScudoDigitale.Core` are fixed right away, then the modules are developed **in parallel** (one worktree per module) and everything not needed for the first release is deferred to v1.1.
> Change of 17/11/2026: packaging (single-file executables + SHA-256) moves **forward from v1.0 to the beta 0.1**, so that people can download and try the passive checks as early as possible.
> Change of 11/12/2026 (decided by Gaetano Cardinale): **tried on Windows only.** The local network checks are tried on a real network only on Windows; the Linux and macOS executables are still published, with their automated tests, and the README says they have not been tried on a real network. Before the v0.2 merge come the names of the devices (SSDP, mDNS), the service greetings and UPnP; the domain ownership proof, the minimal Avalonia app and the comparison between reports move after v1.0.

> Change of 11/12/2026 (decided by Gaetano Cardinale): **v0.3 wireless moves to v1.1**. On 11/12 v0.2 still had discovery, ports, services and UPnP to do, and v1.0 needs CVE matching and a review by 15/12/2026: the four remaining days cannot hold Wi-Fi and Bluetooth as well. v1.0 ships with email, websites, local network, CVE and questionnaires.

> Change of 15/12/2026 (decided by Gaetano Cardinale): **v1.0 moves to January 2027.** Beta 0.2 came out on 11/12, but the CVE matching has not been started and v1.0 does not ship without it and without its review. The exact date is set in early January; the dates of 15/12/2026 below are the original plan.

## Calendar
| Date | Milestone | Done when |
|---|---|---|
| 15/11/2026 | v0.0 skeleton | ✅ CI green on Windows, Linux and macOS |
| from 17/11/2026 | v0.1 work starts | 4 worktrees: Email · Web · Compliance · Reporting |
| 20/11/2026 | checkpoint 1 | email and website checks work on a real domain; if not, decide what to cut |
| 27/11/2026 | checkpoint 2 | v0.1 complete (email, website, GDPR/NIS2, reports) with coverage >90%; if not, cut now |
| 29/11/2026 | release candidate | executables for Windows, Linux and macOS, SHA-256, tested on a clean PC, release page and download page ready |
| **01/12/2026** | **beta 0.1 published** | GitHub pre-release downloadable (latest 04/12/2026) |
| **11/12/2026** | **beta 0.2 published** | local network, GitHub pre-release downloadable |
| January 2027 (was 15/12/2026) | v1.0 | CVE, review and final release (wireless moved to v1.1 on 11/12/2026) |

## Day-by-day plan (actual working days)
| Days | Release | Content | In parallel | Done when |
|---|---|---|---|---|
| **1** | **v0.0 — skeleton** | solution, empty projects, `Core` with `ICheck`, `Finding`, `Severity`, `Confidence`, `Profile`, `ScopeDeclaration`, `IScopeGuard`, `Attribution`; `build/check-headers.ps1`; GitHub Actions (build + test + coverage on Windows/Linux/macOS) | — | CI green on all 3 systems, `Core` contracts 100% tested |
| **2-4** | **v0.1 — passive, released as beta** | `Checks.Email`, `Checks.Web` (passive + indicative GDPR), `Compliance` (GDPR/NIS2 in JSON), `Reporting` (HTML/PDF/JSON), `Cli`; **single-file executables for Windows, Linux and macOS (x64) with SHA-256, GitHub pre-release** | 4 worktrees: Email · Web · Compliance · Reporting; legal verification of references in a separate session | complete report on a real domain and on a test domain, coverage >90%, executables run on a clean PC |
| **5-8** | **v0.2 — network** (CVE in v1.0, ADR-009) | `Checks.Network`, domain ownership proof + active web checks, minimal Avalonia `App` (guided procedure + report opening) | 3 worktrees: Vulnerabilities · Network · App | real LAN scan of the author's own network: devices, ports and services, UPnP, every address inside the authorized range |
| ~~9-11~~ | ~~v0.3 — wireless~~ → **v1.1** | `Checks.Wireless`: Wi-Fi (3 systems) and Bluetooth (Windows + Linux) | 2 worktrees: Wi-Fi · Bluetooth | test BT devices and Wi-Fi networks classified correctly |
| **12-14** | **v1.0 — public** | `Vulnerabilities` (NVD/KEV/EPSS/OSV in SQLite) and CVE matching, security and code review, executables extended to 6 platforms (x64 + arm64), SHA-256 + provenance attestation, final README, signing request to SignPath Foundation | — | downloadable release on GitHub, download page published, by 15/12/2026 |

SignPath signing arrives after the Foundation's approval (external timing): v1.0 ships **with attestation and hashes**, signing is added in a v1.0.x.

## Three scenarios
| Scenario | beta 0.1 | v1.0 |
|---|---|---|
| Optimistic | 29/11/2026 | 11/12/2026 |
| Realistic | 01/12/2026 | 15/12/2026 |
| Pessimistic | 04/12/2026, with less in it (cuts decided at the checkpoints) | 15/12/2026 with wireless and Bluetooth moved to v1.1 — **the scenario taken on 11/12/2026** |

## What is deferred to v1.1 if running late
Already moved (11/12/2026): Wi-Fi and Bluetooth (the whole v0.3). If still late, in this order: comparison between two reports → Have I Been Pwned → Flatpak/Homebrew packages → full Avalonia interface (the minimal guided procedure stays).

## Checklist
- [x] Name, license, platforms, scope decided (14/11/2026)
- [x] Repository created with documentation, ADRs, LICENSE, NOTICE (14/11/2026)
- [x] v0.0 skeleton + CI (15/11/2026, CI green on Windows, Linux and macOS)
- [x] Roadmap updated: beta 0.1 on 01/12/2026 with downloadable executables (17/11/2026)
- [x] `Checks.Email`: SPF, DMARC, DKIM, MX, 11 checks (19/11/2026, [ADR-006](decisions/ADR-006-check-granularity-and-dns-for-email.md)); MTA-STS, DNSSEC, STARTTLS, DNSBL and BIMI moved after the beta
- [x] `Checks.Web`, first pass: HTTPS, certificate, security headers, cookies, security.txt, 15 passive checks (21/11/2026; checkpoint 1 of 20/11 was missed for websites by one day)
- [ ] `Checks.Web`, second pass: TLS versions and ciphers (needs ADR-007: same result on the 3 systems), CMS detection, indicative GDPR
- [x] `Reporting`: HTML, PDF, JSON (25/11/2026; comparison between runs in v0.2)
- [x] `Compliance`: GDPR/NIS2 questionnaires (25/11/2026, [ADR-008](decisions/ADR-008-questionnaires-in-json.md)); legal review of the texts on 27/11
- [x] `Cli`: `scudo scan --mail` with text output (19/11/2026)
- [x] `Cli`: `scudo scan --web`, alone or together with `--mail` (21/11/2026)
- [x] `Cli`: `scudo scan --report <folder>` (25/11/2026)
- [x] `Cli`: questionnaires (`--profile`, `--company`, `--gdpr`, `--nis2`, `--answers`) (25/11/2026)
- [x] Release workflow: single-file executables for Windows, Linux, macOS x64 and arm64 (Apple Silicon, added because it is most Macs today), SHA-256, draft pre-release (28/11/2026)
- [x] v0.1 passive, published as beta 0.1 (01/12/2026)
- [x] v0.2 network: content fixed by [ADR-009](decisions/ADR-009-local-network-scope-and-v0.2-content.md) (09/12/2026); CVE matching (NVD by CPE, KEV, EPSS) moved to v1.0
  - [x] `LocalNetworkScopeGuard`: private range, at most /22, inside the network of an adapter that is up (09/12/2026)
  - [x] CLI `scan --network [range]` and `--yes`: guard wired in, adapter shown and confirmed, VPN warning, overlapping ranges merged, at most 1024 addresses per run (11/12/2026)
  - [x] discovery: TCP connect + ARP table, `NET-DISC-001` (11/12/2026)
  - [x] makers of the devices: IEEE lists through `scudo db update` (11/12/2026, ADR-010)
  - [x] ports and risky services: `NET-PORT-001`, `NET-SVC-001` (11/12/2026, ADR-011)
  - [x] names (mDNS, SSDP), service greetings and HTTP `Server`, UPnP IGD read-only: `NET-UPNP-001` (11/12/2026, ADR-012)
  - [x] independent review of the whole branch and its fixes (11/12/2026)
  - [x] merged into `main`, published as beta 0.2 with tag `v0.2.0-beta` (11/12/2026)
- [ ] ~~v0.3 wireless~~ moved to v1.1 (11/12/2026)
- [ ] v1.0 public (January 2027, was 15/12/2026)
