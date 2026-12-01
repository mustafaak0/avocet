"""Detection rules over loaded events."""

from __future__ import annotations

from dataclasses import dataclass, field

from avocet.analytics.base import (
    ANALYZERS,
    CATEGORIES,
    RANK,
    RULES,
    SEVERITIES,
    Alert,
    Context,
    Rule,
    make,
    rule,
    rule_catalog,
    run,
    visible,
)
from avocet.ioc import Indicator

__all__ = [
    "ANALYZERS",
    "CATEGORIES",
    "RANK",
    "SEVERITIES",
    "Alert",
    "Context",
    "Options",
    "Rule",
    "RULES",
    "make",
    "rule",
    "rule_catalog",
    "run",
    "visible",
    "analyze",
]


@dataclass
class Options:
    """Thresholds. The defaults are tuned to stay quiet on an ordinary workstation's logs."""

    failures: int = 10  # failed logons for one account within `window`
    total: int = 25  # failed logons for one account over the whole export
    brute: int = 30  # failed logons from one address within `window`
    brute_total: int = 100  # failed logons from one address over the whole export
    spray: int = 8  # distinct accounts that turn a brute force into a spray
    after: int = 5  # failures before a successful logon that count as "got in"
    grace: int = 1800  # seconds after the last failure in which a success still counts
    hosts: int = 4  # hosts an account must touch before its spread is reported
    sources: int = 10  # source addresses an account must use before its spread is reported
    kerberos: int = 5  # RC4 service tickets within `window`
    burst: int = 8  # discovery commands within `window` before a burst is reported
    window: int = 600  # seconds
    iocs: list[Indicator] = field(default_factory=list)  # indicators given with --ioc


def analyze(events, options: Options | None = None) -> tuple[Context, list[Alert]]:
    """Index the events and run every analyzer."""
    context = Context(events, options or Options())
    return context, run(context)


# Importing the rule modules registers every rule; keep these at the end of the module.
from avocet.analytics import credentials, defense, detections, discovery, execution, kerberos, logons, persistence  # noqa: E402,F401
