"""Small helpers shared by the analyzers and the reports."""

from __future__ import annotations

import time
from collections import Counter
from datetime import datetime, timezone

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def clock(stamp: datetime | None) -> str:
    """``2026-11-30 14:00:05`` (UTC), ``?`` when the export carried no usable time."""
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if stamp else "?"


def seconds(count: float) -> str:
    """``3h 12m`` for a duration in seconds."""
    count = max(0, int(count))
    if count < 60:
        return f"{count}s"
    if count < 3600:
        return f"{count // 60}m {count % 60:02d}s"
    if count < 86400:
        return f"{count // 3600}h {count % 3600 // 60:02d}m"
    return f"{count // 86400}d {count % 86400 // 3600}h"


def span(first: datetime | None, last: datetime | None) -> str:
    if first is None or last is None:
        return "?"
    return seconds((last - first).total_seconds())


def plural(count: int, word: str = "") -> str:
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def listing(items: list[str] | tuple[str, ...] | Counter, limit: int = 6) -> str:
    """``a, b, c (+12 more)`` - a compact, bounded list for an evidence line."""
    if isinstance(items, Counter):
        pairs = [f"{name} x{count}" if count > 1 else name for name, count in items.most_common()]
    else:
        pairs = list(items)
    shown = ", ".join(pairs[:limit])
    return shown + (f" (+{len(pairs) - limit} more)" if len(pairs) > limit else "")


def most_common(events, value, limit: int = 6) -> str:
    """``listing`` over the values a field takes in a list of events."""
    return listing(Counter(value(event) for event in events if value(event)), limit)


class Timer:
    """Elapsed wall-clock time for the ``done in`` line."""

    def __init__(self) -> None:
        self.started = time.perf_counter()

    def __str__(self) -> str:
        return seconds(time.perf_counter() - self.started)
