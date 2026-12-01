# Contributing

Thanks for helping. Avocet stays small on purpose: one package, no runtime dependencies, and every
detection explained.

## Development setup

```bash
git clone https://github.com/mustafaak0/avocet
cd avocet
python -m pip install -e .[dev]     # pytest and ruff
python -m pytest                    # about a second, no network, no logs needed
ruff check . && ruff format --check .
```

The tests build their events themselves (`tests/builders.py`), in the XML, JSON and CSV shapes Avocet
reads, so they run on any operating system. Reading `.evtx` files needs Windows, and nothing in the test
suite does.

## Ground rules

- **No runtime dependencies.** Development tools belong in `[project.optional-dependencies]`.
- **A rule ships with its test.** Add an event that fires it and, where a benign pattern could trigger it,
  one that must not. If the benign pattern is part of ordinary workstation activity, add it to `BenignDay`
  in `tests/test_reports.py`.
- **Evidence over adjectives.** An alert says how many, which names, which access mask, which command line.
  If a number made the rule fire, the number goes in the evidence.
- **Every rule states its false positives.** An analyst who knows what else causes an alert can dismiss it
  in seconds instead of investigating it for an hour.
- **A rule that raises must not take the report down.** It is recorded as a note, and every test asserts
  that no analyzer raised.
- **Parsers never raise on odd input.** Exports are truncated, mis-encoded and corrupted; count what could
  not be read, return the rest, and move on.
- **Command lines that are antivirus signatures** (credential-dumping tools above all) are written as
  adjacent string literals in the source and in the tests, never placed on a command line. See
  [SECURITY.md](SECURITY.md).
- **Keep `docs/RULES.md` generated.** Run `python -m avocet rules-doc docs/RULES.md` after touching a rule.
- **Say what was verified on what.** Field layouts for the value-only exports come from real exports; when
  you add one, say which Windows version it came from.

## Workflow

`ARCHITECTURE.md` has the step-by-step guides for adding a rule or an input format. In short:

1. Branch, change, add tests, run `pytest` and `ruff`.
2. If you touched a rule and have Windows, run it on a log you know:
   `python -m avocet scan Security.evtx --no-out` and read the alerts against Event Viewer. The public
   [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) collection is a good first
   stop; it is GPL-licensed, so use it to test but do not commit its files.
3. Open a pull request that says what was verified and on which log. "Not tested on a real log" is a useful
   statement; an unverifiable "works" is not.

## Reporting a false positive or a miss

Open an issue with the `avocet info` output, the alert id, and what the host was really doing. If you can
share a small export with the names rewritten by hand, that is ideal. For a miss, the event ids and the
fields the rule should have read are enough to start.
