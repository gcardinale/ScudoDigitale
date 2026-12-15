<p align="center"><strong>🛡️ SCUDO DIGITALE</strong> ("Digital Shield")<br>
Free check of your own security: network, Wi-Fi, websites, email, Bluetooth, GDPR and NIS2</p>

<p align="center">
<a href="LICENSE"><img alt="AGPL-3.0 license" src="https://img.shields.io/badge/license-AGPL--3.0%20%2B%207(b)-blue"></a>
<img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-informational">
<img alt="Status" src="https://img.shields.io/badge/status-in%20development-orange">
</p>

> **Scudo Digitale** is a **free and open-source** program that an owner or security officer runs **on their own PC** to check their own systems. It produces a **report split by area and sorted by severity**, with **CVEs**, likelihood of exploitation and **the fix to apply**.
> **Everything stays on your computer**: no cloud, no telemetry, no data sent to the author. The only outside services are public sources, such as the vulnerability databases and the DNS resolvers of Cloudflare and Google, which see only the public domain names being checked.

## What it checks
| Area | Example checks |
|---|---|
| 🌐 **Local network** | devices present, exposed ports and services (Telnet, FTP, SMB, RDP, UPnP), versions with known CVEs |
| 📶 **Wi-Fi** | protocol (WEP/WPA/WPA2/WPA3), WPS enabled, open networks |
| 🖥️ **Websites** | certificate and TLS, security headers, cookies, outdated CMS, cookies set before consent |
| ✉️ **Email** | SPF, DKIM, DMARC, MTA-STS, DNSSEC, STARTTLS, blacklists |
| 🔵 **Bluetooth** | visible and discoverable devices, chipsets with known vulnerabilities |
| ⚖️ **GDPR** | guided self-assessment for **individuals** and **companies** |
| 🇪🇺 **NIS2** | are you in scope of Legislative Decree 138/2024 (Italy's NIS2 transposition)? Which obligations are you missing? |

Every issue in the report lists: **severity**, **CVE and CVSS score**, **EPSS** (likelihood of exploitation), the **"actively exploited"** flag (CISA KEV catalog), the **confidence** of the detection and **how to fix it**.

## Responsible use
- On **third-party websites and domains** Scudo Digitale runs **passive checks only**: it reads public information that anyone can see by visiting the site or querying DNS.
- **Active checks** (port scanning, exposed files) work only on **your own local network** or on **domains whose ownership you prove**.
- It never attempts logins, never exploits vulnerabilities, never attacks Wi-Fi networks or Bluetooth devices.
- It is a **self-assessment** tool: it does not replace a professional penetration test or legal advice. False positives and false negatives are possible.

## Download
The **beta 0.2** (local network, email, website, GDPR/NIS2 questionnaires and reports) is in [Releases](https://github.com/gcardinale/ScudoDigitale/releases/tag/v0.2.0-beta) since **11 December 2026** (beta 0.1, without the network, came out on 1 December): one executable for Windows, Linux and macOS (Intel and Apple Silicon), .NET included, with SHA-256 hashes. The release notes explain how to verify the download and how to open an executable that is not signed yet. Version 1.0 follows in January 2027 with build provenance attestation.

**Tested on Windows.** The executables for Linux and macOS are built and their automated tests pass on both systems, but the program has been tried on a real network only on Windows. The local network checks read the system's ARP table, which works differently on each system: on Linux and macOS they are expected to work, but nobody has tried them there yet. Reports of how they behave are welcome in the [issues](https://github.com/gcardinale/ScudoDigitale/issues).

To prepare a release: set `<Version>` in `Directory.Build.props`, write `docs/releases/v<Version>.md`, push the tag `v<Version>`; the [Release workflow](.github/workflows/release.yml) tests, builds the four executables and creates a **draft** pre-release to be published by hand.

## Project status
Beta 0.1 out on 1 December 2026, beta 0.2 (local network) on 11 December 2026; v1.0 in January 2027 (it was planned for 15 December 2026). See the [roadmap](docs/03-roadmap.md), the [functional specification](docs/00-functional-spec.md) and the weekly [build journal](docs/journal/README.md).

| Area | Status |
|---|---|
| ✉️ Email (SPF, DMARC, DKIM, MX) | ✅ working — 11 passive checks, `scudo scan --mail` |
| 🔒 Websites (HTTPS, certificate, security headers, cookies, security.txt) | ✅ working — 15 passive checks, `scudo scan --web` |
| 🔒 Websites: TLS versions and ciphers, CMS, cookies before consent | 🗓️ after the beta |
| 📋 GDPR/NIS2 questionnaires, HTML/PDF/JSON report | ✅ working — `--gdpr`, `--nis2`, `--report` |
| 🌐 Local network: which networks may be probed ([ADR-009](docs/decisions/ADR-009-local-network-scope-and-v0.2-content.md)) | ✅ beta 0.2 — `scudo scan --network` chooses and confirms the network and lists its devices with their maker (`scudo db update` downloads the IEEE list, [ADR-010](docs/decisions/ADR-010-device-makers-downloaded-on-request.md)), their name and model, their open ports with the version of the services, the risky services (Telnet, FTP, RDP, VNC, SMB, Docker, ADB, databases — [ADR-011](docs/decisions/ADR-011-port-scan-and-risky-services.md)) and the ports the router forwards by UPnP ([ADR-012](docs/decisions/ADR-012-device-names-service-greetings-and-upnp.md)); tested on Windows only |
| 🧩 CVE database (NVD, CISA KEV, EPSS) | 🗓️ v1.0 |
| 📶 Wi-Fi, 🔵 Bluetooth | 🗓️ v1.1 |

## Try the email checks (from source)
With the beta executable, use `scudo` instead of `dotnet run --project src/ScudoDigitale.Cli --`. From the source code (see *Build from source* below):
```bash
dotnet run --project src/ScudoDigitale.Cli -- scan --mail example.com
dotnet run --project src/ScudoDigitale.Cli -- scan --mail example.com --dkim-selector myselector   # your own DKIM selector
dotnet run --project src/ScudoDigitale.Cli -- scan --help
```
The output lists the problems most urgent first, each with evidence, risk and fix, in English or Italian depending on the system language. The email checks read only public DNS records and send no email, so they work on any domain. DNS queries, for email and for websites, go to Cloudflare and then Google over DNS over HTTPS (they see only the domain names being checked); `--system-dns` uses the DNS of your computer instead.

## Build from source
Requires .NET SDK 10 or later (pinned in `global.json`).
```bash
git clone https://github.com/gcardinale/ScudoDigitale.git
cd ScudoDigitale
dotnet build
dotnet test                              # runs every test project with the 90% coverage gate
pwsh build/check-headers.ps1             # verifies the license header on every .cs file
dotnet run --project src/ScudoDigitale.Cli -- scan --mail example.com
```

## License and attribution
© 2026 **Gaetano Cardinale** — [gcardinale.it](https://gcardinale.it)

Distributed under the **GNU AGPL-3.0-or-later** with additional terms (section 7) described in the [NOTICE](NOTICE) file: anyone who redistributes or modifies the program **must keep the attribution to the author visible** in the interface and in the reports, and may not present modified versions as the official one.

The executables also contain third-party libraries, listed with their licenses in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). PDFsharp and MigraDoc are AGPL-3.0-only, so an executable as a whole is conveyed under the GNU AGPL version 3.

## Reporting a vulnerability
See [SECURITY.md](SECURITY.md).
