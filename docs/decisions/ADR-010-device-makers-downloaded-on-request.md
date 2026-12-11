# ADR-010 — Device makers from the IEEE list, downloaded on request
> **Status:** accepted · **Decision maker:** Gaetano Cardinale · **Date:** 2026-12-11

## Context
`NET-DISC-001` lists the devices on the local network with their hardware (MAC) address. An owner recognizes a device more easily by its maker ("Vodafone", "Konica Minolta", "Apple") than by six bytes. The maker is read from the first 24, 28 or 36 bits of the address, which the IEEE Registration Authority assigns to companies and publishes in three lists: MA-L (`oui.csv`), MA-M (`mam.csv`) and MA-S (`oui36.csv`).

On 11/12/2026 the MA-L list had 40,678 entries (3.9 MB). Looked up by hand, it named the maker of 10 of the 11 non-randomized devices of the author's home network; the eleventh belongs to an MA-M or MA-S block, which the MA-L list only marks as "IEEE Registration Authority".

Two questions were open:
- **Distribution.** The repository and the executables are public. Whether the IEEE terms allow the lists to be redistributed had not been checked. In the EU a database can be protected even when it only holds company names (the sui generis right of Directive 96/9/EC).
- **Zero telemetry.** The program must not connect anywhere except the declared targets and the declared public sources (zero telemetry, README).

## Options considered
- **A — A compact copy inside the program.** Works at once and offline. It needs the redistribution question settled before every release, and the copy ages with each release.
- **B — Downloaded on request with `scudo db update`**, the command already planned for the CVE database of v1.0 (docs/01-architecture.md). Nothing is redistributed. The program downloads only when the user runs the command, from the IEEE's own site, and keeps the list on the computer. Without the list, the maker is missing and the report says how to get it.

## Decision
**B** (Gaetano Cardinale, 11/12/2026).
- `scudo db update` downloads the three IEEE lists from `standards-oui.ieee.org` and saves one compact file (`vendors.tsv`: prefix and name, with the date of the download) in the data folder of the user (`ScudoDigitale` under the local application data folder of the system). The old file is replaced only when the three downloads and their reading have all succeeded.
- The IEEE Registration Authority becomes a declared public source, next to NVD, CISA KEV, EPSS and OSV. Only an explicit `db update` contacts it; a scan never does.
- The longest prefix wins: MA-S, then MA-M, then MA-L. Entries named "IEEE Registration Authority" (blocks split further) and "Private" are not makers and are skipped.
- A randomized address (the "locally administered" bit) has no maker: none is shown.
- When the list is missing, `NET-DISC-001` adds one Info finding to the device list saying that the makers are not shown and how to download them.

## Consequences
- ✅ No redistribution question for the release; the list is as fresh as the user's last `db update`.
- ✅ `db update` exists before v1.0; the CVE database will add its sources to the same command.
- ⚠️ A first scan without `db update` shows no makers. The finding says so.
- ⚠️ `db update` is a connection to a third party (the IEEE sees the computer's IP address). It is the user's choice, stated in the help of the command.
- 🔍 If the IEEE changes the format or the address of the lists, `db update` fails and keeps the previous file; the error says which list could not be read.
