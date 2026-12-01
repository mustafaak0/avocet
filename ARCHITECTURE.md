# Architecture

Avocet is one package with four layers: loaders that turn exports into events, a rule catalogue with the
analyzers that apply it, an overview (timeline and logon table) built from the same events, and reports that
render all of it. Everything an analyst sees is derived from `avocet.model.Event`.

```
loaders.py            positional.py
   |                       |
   +--> Event (model.py) <-+          one object per record, whatever the input shape
             |
             v
   analytics.base.Context            events sorted by time and indexed by (log, event id)
             |
             +--> analytics.<module>  one module per category; each registers rules and analyzers
             |        |
             |        +--> Alert      rule id + host + actor + target + evidence + record numbers
             |        |
             |        +--> commands.py  process creations from every source, signature tables
             |
             +--> analytics.overview   timeline of notable events, logon table
             |
             v
   report/    Report (scrub.py for --anonymize)  ->  console.py  html.py  markdown.py  files.py
```

## Loaders

`loaders.load(paths, options)` walks the paths, detects the format of each file by extension and then by
its first bytes, and returns a `LogSet`: the events, one `Source` per file with its counts and notes, and
the notes of the whole load. A file that cannot be read becomes a note; only when *nothing* could be read
does `load` raise `LoadError`.

Text is decoded from bytes in this order: a byte-order mark, UTF-8, the encoding declared in the XML
header, the system code page (Windows), and finally UTF-8 with replacement.

| Shape | How it is read |
|---|---|
| XML | `loaders._read_xml` scans for `<Event` followed by a space or `>`, so the `<Events>` wrapper of an Event Viewer export and the back-to-back records of `wevtutil qe` are both handled. Each record is parsed on its own with `xml.etree`; a record that fails to parse is counted and the scanner resumes at the next `<Event`, so one corrupt record never swallows its neighbour. |
| `.evtx` | `wevtutil qe FILE /lf:true /f:xml` renders the file; its output is UTF-8 or the system code page, which the decoder handles. Windows only; `--no-evtx` disables. |
| JSON | One document, a list, a `{"value": [...]}` PowerShell wrapper, JSON Lines, or many pretty-printed documents back to back (`raw_decode` loop). A row that carries its own `Xml` is parsed as XML. |
| CSV | Delimiter sniffed among `, ; tab |`; the header names the fields. |

### Field names

`Event.get()` normalises names (case, spaces, `_`, `-`), so `Old Value`, `old_value` and `OLDVALUE` are the
same field: EvtxECmd strips spaces from Defender's field names, PowerShell keeps them.

When an export keeps only the *values* (PowerShell's `Properties`, the Event Viewer's `ReplacementStrings`,
or `<Data>` elements without a `Name`), `positional.apply_layout` puts the names back for the event ids the
rules read. Layouts that changed over the years are keyed by the number of values in the record: 4624 has
the 28-value layout of Windows 11 22H2 and the November 2022 updates, and the older 21/23/27-value layouts
that share one prefix. For 4768 the order of `PreAuthType` and `TicketEncryptionType` is told apart by
shape. Such an event is marked `layout="positional"` and the source notes say how many there were.

### Channels

`model.classify(channel, provider, eid)` maps a record to one of `security`, `system`, `powershell`,
`sysmon`, `taskscheduler`, `defender`, `applocker`, `wmi`, `other`. The channel name is used when present;
otherwise the provider; as a last resort a handful of event ids that only exist in one log. Service Control
Manager events are additionally checked for their provider, because ids such as 7036 are reused by others.

## The model

`Event` carries: the UTC time (or `None`), the event id, the channel key, the computer, the provider, the
payload as a name→value dictionary and as a positional list, the record number, the SID from the system
section, the source file and the index within it, the layout, and the rendered message when the export kept
one. Small helpers on it give the subject, the target account, the logon type and a `ref` such as
`Security.xml #452811` for finding the record again.

Events without a usable timestamp are kept and counted (`undated`) but left out of the time-based rules.

## Rules

A *rule* is a static description registered with `analytics.base.rule(...)`: id, title, default severity,
category, what it looks for, what to do next, ATT&CK techniques, false positives and the sources it reads.
An *analyzer* is a function decorated with `@analyzer` that takes the `Context` and returns `Alert`s.
`analytics.run` calls every analyzer in registration order; one that raises is recorded as a note on the
context instead of ending the run (and every test asserts that no analyzer raised).

Ids are `A` plus four digits: the first two name the category (`10` logons, `11` Kerberos, `12` credential
access, `13` execution, `14` persistence, `15` defense, `16` discovery, `18` detections).

An `Alert` is a rule that fired for one host, actor and target, with evidence lines, the count and time
range, and record references for finding the events again. `severity` may be raised above the rule's default
and `label` may replace the title with something more specific ("password spraying", "NTLMv1 in use",
"running as SYSTEM").
The report shows all severities in the banner and lists those from `--min-severity` up.

### Command lines

Process creations reach the logs through Security 4688, Sysmon 1, Task Scheduler 200/129 and Sysmon 20
(WMI consumers). `commands.collect_commands` puts them on one footing as `Command` objects, and every
signature rule reads them all with the same code. Signature tables are `(regex, label)` pairs compiled with
`commands.table`; they are matched against a normalised form of the text (lower-case, single-spaced,
quote-free). Tool names that are themselves antivirus signatures are written as adjacent string literals so
that endpoint protection does not flag this source file.

Script blocks (PowerShell 4104) are reassembled from their parts by `ScriptBlockId` before scanning.

### Thresholds

`analytics.Options` holds the numbers; the CLI exposes four of them (`--failures`, `--window`, `--spray`,
`--hosts`). `analytics.base.bursts` computes the largest number of events inside any window, which is what
"within ten minutes" means in the evidence.

## Overview

`analytics.overview.timeline` selects the events worth reading even when no rule fired (account changes,
services, start types, tasks, log clears, Defender detections, Sysmon service state, WMI subscriptions) and
`logon_table` groups successful logons by account, type and source with the failures beside them.

## Reports

`report.Report` joins the `LogSet`, the `Context` and the alerts, applies `--min-severity`, builds the
overview tables, and owns the optional `Scrubber` (`scrub.py`), which replaces hosts, accounts, domains,
addresses and domain SIDs with stable pseudonyms. Every string that leaves a report goes through
`Report.scrub`.

| Module | Output |
|---|---|
| `report/console.py` | The terminal report: banner, alerts by category, timeline and logon tables. |
| `report/html.py` + `style.py` | A self-contained HTML page (no external assets); everything is escaped. |
| `report/markdown.py` | `report.md` for tickets. |
| `report/files.py` | `results.json`, the three CSV tables, and `docs/RULES.md`. |

## Adding a rule

1. Describe it: in the module of its category, call `rule(...)` with an id that continues the category's
   numbering. Write the summary as what an analyst would see, the advice as the next step, and the false
   positives as what in a healthy environment also triggers it.
2. Find the events: `ctx.select("security", 4720)` returns the dated events of one log class in time order.
   For command lines use `command_alerts(ctx, YOUR_SIGNATURES)`; for script blocks `ctx.script_blocks()`.
3. Return `make(RULE_ID, host=..., actor=..., target=..., summary=..., evidence=[...], **timed(events))`.
   Raise `severity=` or set `label=` when the evidence says more than the default.
4. Add a test that fires it and, where a benign pattern exists, one that must not, in
   `tests/test_<category>_rules.py`. If the benign pattern is part of ordinary workstation activity, add
   its events to `BenignDay` in `tests/test_reports.py`.
5. Run `python -m avocet rules-doc docs/RULES.md`, then `pytest` and `ruff check . && ruff format .`.

## Adding an input shape

Loaders turn bytes into text (`decode`), text into records, records into `Event`s. A new shape needs the
record step and a case in `detect`; `tests/test_loaders.py` has the pattern for each existing one. If the
shape loses field names, extend `positional.LAYOUTS` from a real export, and key the layout by the number
of values when Windows changed the template.
