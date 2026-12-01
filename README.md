# Avocet

**Windows event-log triage for SOC analysts.** Avocet reads exported Windows event logs and answers the
first three questions of an investigation: *what happened, what is wrong with it, and what should I look at
first* - as alerts with evidence, not as a wall of events.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)](pyproject.toml)

- **56 detection rules** across logons, Kerberos, credential access, execution, persistence, defense
  tampering and discovery, each mapped to MITRE ATT&CK where a technique applies
- **The logs that matter**: Security, System, Sysmon, PowerShell, Task Scheduler and Microsoft Defender,
  from XML, JSON, CSV or (on Windows) `.evtx` files
- **Zero dependencies**: a single Python package, nothing to install on the analysis machine
- **A report an analyst can act on**: what happened, the events that prove it, what to do next, and what
  commonly triggers the rule by mistake
- **Bring your own indicators**: `--ioc iocs.txt` matches addresses, domains and hashes against the logs

## Why

An exported event log lands on an analyst's desk with "is this bad?". The manual routine is filtering in
Event Viewer, hunting through XML, and keeping notes. It works, it is slow, and the result depends on who is
on shift. Avocet turns that routine into one command with a repeatable output, and leaves the drill-down to
Event Viewer with record numbers to start from.

An avocet is a wading bird that sweeps its bill through the shallows and sifts food out of the sediment.

```
            exported logs (.evtx, .xml, .json, .csv: files or a folder)
                                     |
        +----------------------------+----------------------------+
        |                         load                           |
        |  decode -> find <Event> -> parse -> one Event each     |
        |  (field names reconstructed where the export lost them)|
        +----------------------------+----------------------------+
                                     |
        +----------------------------+----------------------------+
        |                        rules                            |
        |  logons | Kerberos | credential access | execution      |
        |  persistence | defense tampering | discovery | detections|
        +----------------------------+----------------------------+
                                     |
          console      report.html   report.md   results.json   *.csv
```

## Quick start

```bash
git clone https://github.com/mustafaak0/avocet
cd avocet

python -m avocet scan export.xml --no-out     # triage on the terminal only
python -m avocet scan logs/                   # a folder: every log file in it, as one case
python -m avocet scan Security.evtx           # .evtx directly (Windows; read through wevtutil)
python -m avocet timeline export.xml          # the notable events, newest first
python -m avocet logons export.xml            # successful logons by account, type and source
python -m avocet rules                        # the rule catalogue
```

`pip install .` gives you an `avocet` command. Python 3.10 or newer is the only requirement.

### Getting the logs out

Any of these works; XML is the best because it keeps the field names.

```powershell
wevtutil epl Security C:\cases\case1\Security.evtx      # copy the .evtx (administrator for the Security log)
wevtutil qe Security /f:xml > C:\cases\case1\Security.xml   # or export XML
Get-WinEvent -LogName Security | ForEach-Object { $_.ToXml() } > security.txt   # PowerShell, same XML
Get-WinEvent -LogName System | ConvertTo-Json -Depth 3 > system.json             # JSON: Avocet puts the names back
```

| Input | How Avocet reads it |
|---|---|
| XML from Event Viewer, `wevtutil qe`, or `ToXml()` | Records are found wherever they are and however they are separated; a corrupt record is counted, not fatal |
| `.evtx` | Rendered to XML by the built-in `wevtutil` (Windows only; `--no-evtx` never shells out) |
| JSON / JSON Lines | PowerShell's `ConvertTo-Json` (both the `/Date()/` and the ISO timestamp), or any export with named fields |
| CSV | Header-driven: whatever names the columns carry |
| Exports that lost the field names | Names are reconstructed from the value order for the events the rules need (see [Limits](#limits-stated-plainly)) |

## A real run

Three Sysmon logs from a public attack-sample collection, run as one case:

```
$ python -m avocet scan sysmon_10_1_memdump_comsvcs_minidump.evtx persistence_SilentProcessExit_ImageHijack_sysmon_13_1.evtx de_portforward_netsh_rdp_sysmon_13_1.evtx --no-out --top 5

Avocet 0.1.0  sysmon_10_1_memdump_comsvcs_minidump.evtx, persistence_SilentProcessExit_ImageHijack_sysmon_13_1.evtx, de_portforward_netsh_rdp_sysmon_13_1.evtx
22 events · 2 host(s) · 2019-05-23 17:45:34 to 2019-08-30 12:54:08 UTC (98d 19h)
logs  Sysmon x22
events Sysmon 1 x14, Sysmon 13 x4, Sysmon 7 x2, Sysmon 11, Sysmon 10
note  not UTF-8; decoded with the system code page

Alerts  1 critical · 2 high · 3 medium · 1 info

CREDENTIAL ACCESS
  [CRITICAL] A1203 LSASS memory dumping command
            MSEDGEWIN10 · C:\Windows\System32\rundll32.exe
            comsvcs.dll MiniDump run on MSEDGEWIN10 (1 time(s))
            • 2019-08-30 12:54:08  rundll32 c:\windows\system32\comsvcs.dll, minidump 4868 c:\windows\system32\note...
            • matched: comsvcs.dll MiniDump

SUSPICIOUS EXECUTION
  [MEDIUM  ] A1306 Execution from a writable path
            IEWIN7 · c:\windows\temp\evil.exe
            evil.exe ran from c:\windows\temp (2 time(s))
            • 2019-06-19 17:22:58  c:\windows\temp\evil.exe, started by werfault.exe as IEWIN7\IEUser  [process]
            • 2019-06-19 17:23:11  c:\windows\temp\evil.exe, started by werfault.exe as IEWIN7\IEUser  [process]
            • started by: werfault.exe
...
PERSISTENCE AND ACCOUNT MANIPULATION
  [HIGH    ] A1406 Hijacked execution path written
            IEWIN7 · C:\Windows\system32\reg.exe · notepad.exe
            GlobalFlag set on notepad.exe: DWORD (0x00000200)
            • HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\GlobalFlag...
            • written by C:\Windows\system32\reg.exe as unknown
  [HIGH    ] A1406 Hijacked execution path written
            IEWIN7 · C:\Windows\system32\reg.exe · notepad.exe
            SilentProcessExit monitor on notepad.exe: C:\windows\temp\evil.exe
            • HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe\MonitorProcess = C:\w...
...
```

Two registry values and one command line tell the whole story: a GlobalFlag on notepad.exe, a monitor
process for when notepad exits, and that monitor is the binary that ran from `Windows\Temp`.

## What it finds

| Category | Examples | Rules |
|---|---|---|
| Logons and brute force | Failed logons per account and per source (a spray is labelled), the logon that got in, NTLM (and NTLMv1) network logons, RDP from a public address, anonymous loopback logons, an account active on many hosts, administrative-share access and remote writes | A1001-A1009 |
| Kerberos abuse | Kerberoasting, AS-REP roasting, a ticket for krbtgt or for a realm the logs never show, pre-authentication guessing and spraying, account enumeration | A1101-A1105 |
| Credential access | Handles to LSASS (4656/4663, Sysmon 10), dumping commands, SAM/LSA/NTDS and shadow-copy commands, credential-theft script blocks, credential stores, DCSync | A1201-A1207 |
| Suspicious execution | Encoded PowerShell (decoded into the evidence), download cradles, suspicious script blocks, tool downloads, LOLBins, execution from writable paths, shells started by document readers, accessibility tools or core processes, renamed binaries | A1301-A1309 |
| Persistence and accounts | Services, scheduled tasks, Run keys, hijacked execution paths (IFEO, Winlogon, AppInit, ServiceDll, COM, file associations), WMI subscriptions, account creation, privileged groups, deletion and resets, SID History, GPO links, direct SAM writes | A1401-A1413 |
| Defense evasion and tampering | Audit and event logs cleared, audit policy changed, security tooling stopped or altered, Defender protection and exclusions, recovery inhibited, firewall weakened and port proxies | A1501-A1508 |
| Discovery | Account, group, system and network discovery (a burst is called out), BloodHound, PowerView, Rubeus and friends | A1601-A1603 |
| Detections and threat intelligence | Defender detections with the action taken; your own addresses, domains and hashes | A1801-A1802 |

Every rule is documented with its logic, its sources, ATT&CK mapping, what to do next and its common false
positives: [docs/RULES.md](docs/RULES.md) (generated with `avocet rules-doc`).

### Severity

| Severity | Meaning |
|---|---|
| `critical` | Something almost certainly succeeded: credentials dumped, a brute force followed by a logon, ransomware preparation. |
| `high` | A clear indicator of compromise or a control switched off. |
| `medium` | Needs a decision: a brute force, persistence, a suspicious command that has legitimate uses. |
| `low` | Context an analyst should know, but that is often legitimate. |
| `info` | Observations with no action attached, for the record. |

## How to read a result

An alert is a *rule* that fired on one **host** for one **actor** and **target**, with the **evidence**
that made it fire (counts, names, access masks, the command line) and the record numbers to find the events
again. Every rule states what else triggers it, so an analyst who knows the environment can dismiss a known
agent in seconds instead of investigating it for an hour.

Next to the alerts, two tables give context whether or not a rule fired: a **timeline** of notable events
(account changes, services, tasks, log clears, WMI subscriptions, Defender detections) and the **logon
table** (successful logons by account, type and source, with the failures next to them).

Two things are deliberate:

- **Encoded PowerShell is decoded.** The evidence shows what the payload says, not just that it was encoded.
- **Identities can be anonymised.** `--anonymize` replaces hosts, accounts, domains, addresses and domain
  SIDs with stable pseudonyms, so a report can go into a ticket; `--salt` keeps two reports consistent.

## Outputs

`avocet scan export.xml` writes a folder under `avocet-results/`:

| File | Use |
|---|---|
| `report.html` | Self-contained: severity, alerts with evidence, advice and false positives, timeline, logons, ATT&CK coverage. |
| `report.md` | The same alerts for a ticket or a pull request. |
| `results.json` | Everything machine-readable, including the definitions of the rules that fired. |
| `alerts.csv` `timeline.csv` `logons.csv` | For spreadsheets and further pivoting. |

`--fail-on high` returns exit code 3 when an alert of that severity or higher fires, for scripts.
`--min-severity`, `--top N` and `--advice` shape the terminal output.

### Thresholds

| Option | Default | Meaning |
|---|---|---|
| `--failures N` | 10 | Failed logons for one account within the window that count as guessing |
| `--window SECONDS` | 600 | The burst window |
| `--spray N` | 8 | Distinct accounts that turn a brute force into a spray |
| `--hosts N` | 4 | Hosts an account must touch before its spread is reported |

## Limits, stated plainly

- **It reads exports, not live hosts.** Copy the `.evtx` or export the XML first. `.evtx` files are rendered
  by `wevtutil`, so that path needs Windows; everywhere else, export XML.
- **Exports that lost the field names are read on a best effort.** PowerShell's `ConvertTo-Json` and the
  Event Viewer's CSV keep values, not names. Avocet reconstructs the names for about thirty-five event ids
  from the documented layouts (it tells you how many records this affected); Windows changed several of them
  over the years, and 4624 in particular has two modern layouts that are told apart by value count. XML
  never has this problem.
- **"Stopped" and "disabled" are words in the host's language.** Service and Defender events carry
  translated text. The rules key on service and product *names*, which do not change, and recognise the
  words for *stopped* and *disabled* in about ten languages for the rest.
- **No baseline.** Rules cannot know that an account never logs on at night. They find patterns that are
  wrong on their face: a spray, a dump, a hijacked key, a cleared log.
- **Heuristics are heuristics.** Discovery commands, NTLM logons and Run keys are context, not verdicts;
  they are reported as info or low for that reason. Read the false positives before dismissing or escalating.
- **Built for exports of up to a few hundred thousand events.** The whole file is held in memory.
- **Not a replacement for a SIEM, Hayabusa or Chainsaw.** It is the first pass that tells you where to point
  them, on a machine where nothing can be installed.

## Verification

- **194 tests** built from synthetic events in every input shape (no Windows needed): each rule has an
  event that fires it and, where a benign pattern exists, one that must not; a benign workstation day must
  produce nothing above `low`; corrupt, truncated and mis-encoded input is counted, never fatal.
- **Run over 46 public attack-sample logs** from the
  [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) collection (read through
  `wevtutil`, not redistributed): all 46 loaded (1,378 events), 40 produced at least one alert, 77 alerts
  from 32 rules, no analyzer failure. Among them: comsvcs MiniDump, Mimikatz against LSASS, Dumpert,
  Kerberos spraying, SID History, a fake computer account, a cleared audit log, Defender detections, a
  Winlogon Shell hijack, a WMI subscription, an abbreviated `netsh` port proxy and an Emotet script block.
- **The same log exported four ways** (`wevtutil` XML, PowerShell 5.1 `ConvertTo-Json`, `ConvertTo-Csv`,
  PowerShell 7 `ToXml()`; 3,000 System events) produced the same alerts from each.
- Written for Python 3.10+; tested on 3.12 on Windows 11. `.evtx` reading and the real-log checks were done
  on Windows only.

## Documentation

- [docs/RULES.md](docs/RULES.md) - every rule: logic, sources, ATT&CK, next steps, false positives
- [ARCHITECTURE.md](ARCHITECTURE.md) - the pipeline, the data model, how to add a rule or an input format
- [CHANGELOG.md](CHANGELOG.md) - what changed
- [CONTRIBUTING.md](CONTRIBUTING.md) - development setup
- [SECURITY.md](SECURITY.md) - what Avocet does with untrusted input

## Related

Avocet is the host-side companion of Gannet, which triages a packet capture the same way. Tyrian checks
detections *live* on a host after an emulation; Avocet reads the logs *after the fact*, from one host or
fifty. [LogSentinel](https://github.com/mustafaak0/logsentinel) does the same for SSH auth logs, and
[AlertDeck](https://github.com/mustafaak0/alertdeck) is where triaged alerts go next.

## License

[MIT](LICENSE)
