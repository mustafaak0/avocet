# Security policy

## What Avocet is

Avocet is a defensive triage tool for SOC analysts. It reads exported Windows event logs and writes
reports. It makes no network connections of its own, changes nothing outside its output directory, and
never executes anything found in a log. The only program it starts is Windows' own `wevtutil`, to render
`.evtx` files as XML, and only on Windows (`--no-evtx` forbids even that).

## Untrusted input

Event logs from a compromised host are hostile input: they contain attacker-controlled strings, and a
crafted file can try to make a parser misbehave. The code is written for that:

- a record that cannot be parsed is counted and skipped, and the scanner resumes at the next record;
- XML is parsed with the standard library's `ElementTree` (expat), which does not resolve external
  entities; a record is parsed on its own, never a whole file at once;
- every string is length-bounded before it reaches an evidence line;
- HTML output escapes everything, including command lines and account names taken from the log;
- JSON and CSV output are produced by the standard library's encoders.

If you find a log that crashes Avocet, hangs it or makes it write outside its output directory, please
report it.

## What reports contain

A report quotes what the logs contain: account names, host names, addresses, command lines, and - when a
log recorded them - paths and arguments that may include credentials. Treat `avocet-results/` as you would
treat the logs it was made from. `--anonymize` replaces identities with pseudonyms before a report is
written; it does not remove file paths or command lines.

## Detection signatures in this source

Some command lines Avocet looks for are, by themselves, signatures that endpoint protection recognises.
They are stored as adjacent string literals so that security software does not flag this repository, and
the tests build them the same way. Placing such a command line on a real command line - for example when
renaming a sample file - can trigger a detection on the machine that does it.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability").
If it is not enabled there, open a normal issue saying only that you found a security problem and how to
reach you; do not include the details or the proof-of-concept file in the issue.

Include the Avocet version, the command, the log file or the smallest file that reproduces the problem, and
what happened.

## Scope

Only the Avocet package is in scope. The content of the logs, and the detections produced by other products
that may appear in an Avocet report, are not.
