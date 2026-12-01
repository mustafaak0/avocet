# Changelog

All notable changes to Avocet are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-01

### Added

- Loaders for Windows event exports: XML in every export form (Event Viewer, `wevtutil qe`, `ToXml()`),
  JSON and JSON Lines including PowerShell's `ConvertTo-Json`, header-driven CSV, and `.evtx` on Windows
  through the built-in `wevtutil`. Corrupt, truncated and mis-encoded records are counted, never fatal.
- Reconstruction of field names for exports that keep only the values, with value-count-keyed layouts for
  the templates Windows changed (4624, 4720, 4648, 4776, 4768).
- 56 detection rules in eight categories, each with ATT&CK mapping, next steps and false positives:
  logons and brute force (A1001-A1009), Kerberos abuse (A1101-A1105), credential access (A1201-A1207),
  suspicious execution (A1301-A1309), persistence and accounts (A1401-A1413), defense evasion and
  tampering (A1501-A1508), discovery (A1601-A1603), platform detections and threat intelligence
  (A1801-A1802).
- Process creations from Security 4688, Sysmon 1, Task Scheduler and WMI consumers read through one set of
  signatures; PowerShell script blocks reassembled from their parts; encoded commands decoded into the
  evidence.
- Overview tables: a timeline of notable events and the logon table, whether or not a rule fired.
- Outputs: console report, self-contained HTML, Markdown, JSON and three CSV tables.
- Privacy controls: stable pseudonyms for hosts, accounts, domains, addresses and domain SIDs
  (`--anonymize`, `--salt`).
- Bring-your-own indicators (`--ioc`): addresses, domains and hashes, defanged or not.
- `--fail-on SEVERITY` for automation, `--min-severity`, `--advice`, `--top`, and four threshold options.
- 194 tests with synthetic events in every input shape; a rule-document generator (`avocet rules-doc`).

### Verified

- Run over 46 public attack-sample logs (EVTX-ATTACK-SAMPLES): all loaded, 40 with alerts, 77 alerts from
  32 rules, no analyzer failure.
- The same 3,000-event System log exported four ways produced the same alerts from each.

[0.1.0]: https://github.com/mustafaak0/avocet/releases/tag/v0.1.0
