"""Read exported Windows event logs in the shapes analysts are handed.

XML in any of its export forms, JSON or JSON Lines, CSV, and ``.evtx`` on Windows through
``wevtutil``. Every record becomes one :class:`avocet.model.Event`; a record that cannot be
parsed is counted and skipped, never fatal.
"""

from __future__ import annotations

import codecs
import csv
import io
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from avocet.model import Event, classify, norm_key, parse_time
from avocet.positional import LAYOUTS, apply_layout

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

FORMATS = {".xml": "xml", ".json": "json", ".jsonl": "json", ".ndjson": "json", ".csv": "csv", ".evtx": "evtx"}


class LoadError(Exception):
    """Nothing could be read from an input."""


@dataclass
class LoadOptions:
    channel: str = ""  # --channel: for exports that do not say which log they came from
    computer: str = ""  # --computer: the same for the host name
    no_evtx: bool = False  # --no-evtx: never shell out to wevtutil


@dataclass
class Source:
    path: str
    format: str = ""  # xml, json, csv, evtx
    events: int = 0
    skipped: int = 0  # records that could not be parsed
    notes: list[str] = field(default_factory=list)


@dataclass
class LogSet:
    """Everything that was read: events in file order, plus what went wrong while reading."""

    events: list[Event]
    sources: list[Source]
    notes: list[str]
    undated: int = 0


def decode(raw: bytes) -> tuple[str, str | None]:
    """Text from file bytes: byte-order mark, then UTF-8, then the declared or the system code page."""
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig"), None
    if raw[:4] in (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE):
        return raw.decode("utf-32"), None
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16"), None
    if len(raw) > 1 and raw[0] and not raw[1] and b"\x00" in raw[:64]:
        return raw.decode("utf-16-le"), "UTF-16 without a byte-order mark"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        pass
    declared = re.search(rb"""^<\?xml[^>]*encoding=["']([A-Za-z0-9_.:-]+)["']""", raw[:300], re.I)
    if declared:
        try:
            return raw.decode(declared.group(1).decode("ascii")), None
        except (LookupError, UnicodeDecodeError):
            pass
    if sys.platform == "win32":
        try:
            return raw.decode("mbcs"), "not UTF-8; decoded with the system code page"
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace"), "contained bytes that are not valid text; they were replaced"


def load(paths: list[str], options: LoadOptions | None = None) -> LogSet:
    """Read every input into one :class:`LogSet`; raises :class:`LoadError` when nothing was read."""
    options = options or LoadOptions()
    notes: list[str] = []
    sources: list[Source] = []
    events: list[Event] = []
    files = gather(paths, notes)
    for path in files:
        source = Source(path)
        try:
            source.format = detect(path, options)
            read_into(path, source.format, options, source, events)
        except (LoadError, OSError) as exc:
            source.notes.append(str(exc))
            notes.append(f"{os.path.basename(path)}: {exc}")
        sources.append(source)
    if not events:
        raise LoadError("; ".join(notes) or "no input files")
    undated = sum(1 for event in events if event.time is None)
    if undated:
        notes.append(f"{undated:,} event(s) carry no usable timestamp; time-based rules skip them")
    return LogSet(events, sources, notes, undated)


def gather(paths: list[str], notes: list[str]) -> list[str]:
    """Files behind the given paths; directories are walked, order is kept, repeats are dropped."""
    files: list[str] = []
    for path in paths:
        if os.path.isdir(path):
            for root, folders, names in os.walk(path):
                folders[:] = sorted(name for name in folders if not name.startswith("."))
                files += [os.path.join(root, name) for name in sorted(names) if not name.startswith(".")]
        elif os.path.exists(path):
            files.append(path)
        else:
            notes.append(f"{path}: not found")
    return list(dict.fromkeys(files))


def detect(path: str, options: LoadOptions) -> str:
    """Format of a file: by extension, and by its first bytes when the extension says nothing."""
    extension = os.path.splitext(path)[1].lower()
    if extension in FORMATS and extension != ".evtx":
        return FORMATS[extension]
    with open(path, "rb") as handle:
        head = handle.read(65536)
    if head.startswith(b"ElfFile"):
        if options.no_evtx:
            raise LoadError(".evtx reading is disabled (--no-evtx); export the log as XML instead")
        return "evtx"
    if extension == ".evtx":
        raise LoadError("not an .evtx file (wrong header)")
    text, _ = decode(head)
    stripped = text.lstrip("\ufeff")
    if stripped.startswith("<") and ("<Event" in stripped[:400] or "<?xml" in stripped[:100]):
        return "xml"
    if stripped[:1] in {"{", "["}:
        return "json"
    first = stripped.splitlines()[0].lower() if stripped else ""
    if "," in first and any(key in first for key in ("eventid", "event_id", "event id", "record", "timestamp")):
        return "csv"
    raise LoadError("unrecognised format (expected XML, JSON, CSV or .evtx)")


def read_into(path: str, fmt: str, options: LoadOptions, source: Source, events: list[Event]) -> None:
    """Parse one file, appending to ``events`` and filling in ``source``."""
    if fmt == "evtx":
        text, note = evtx_xml(path)
        fmt = "xml"
    else:
        with open(path, "rb") as handle:
            text, note = decode(handle.read())
    if note:
        source.notes.append(note)
    name = os.path.basename(path)
    before = len(events)
    if fmt == "xml":
        skipped = _read_xml(text, name, options, source, events)
    elif fmt == "json":
        skipped = _read_json(text, name, options, events)
    else:
        skipped = _read_csv(text, name, options, events)
    source.events = len(events) - before
    source.skipped = skipped
    if not source.events:
        raise LoadError(f"no events could be read ({skipped} unparsable record(s))")
    if skipped:
        source.notes.append(f"{skipped:,} record(s) could not be parsed and were skipped")
    positional = sum(1 for event in events[before:] if event.layout == "positional")
    if positional:
        source.notes.append(f"{positional:,} event(s) came through without field names; names were reconstructed")


def evtx_xml(path: str) -> tuple[str, str | None]:
    """``wevtutil`` renders an ``.evtx`` file as XML events, back to back, on one line."""
    if sys.platform != "win32":
        raise LoadError(".evtx files are read through wevtutil on Windows; export the log as XML elsewhere")
    try:
        proc = subprocess.run(
            ["wevtutil", "qe", path, "/lf:true", "/f:xml"],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        raise LoadError(f"wevtutil could not be started ({exc})") from exc
    if not proc.stdout:
        detail = decode(proc.stderr)[0].strip().splitlines()
        raise LoadError("wevtutil could not read the file" + (f": {detail[0]}" if detail else ""))
    return decode(proc.stdout)


# --- XML -----------------------------------------------------------------------------------------


def _event_start(text: str, pos: int) -> int:
    """Position of the next ``<Event ...>`` opening tag at or after ``pos``, or -1."""
    start = text.find("<Event", pos)
    while start >= 0 and (start + 6 >= len(text) or text[start + 6] not in " \t\r\n>"):  # <Events> is the wrapper
        start = text.find("<Event", start + 1)
    return start


def _read_xml(text: str, name: str, options: LoadOptions, source: Source, events: list[Event]) -> int:
    if "<Event" not in text:
        raise LoadError("no <Event> elements")
    skipped = 0
    pos = 0
    while (start := _event_start(text, pos)) >= 0:
        end = text.find("</Event>", start)
        if end < 0:  # a record cut off at the end of the file
            skipped += 1
            break
        try:
            root = ET.fromstring(text[start : end + 8])
        except ET.ParseError:
            skipped += 1
            inner = _event_start(text, start + 6)  # do not let a corrupt record swallow the one after it
            pos = inner if start < inner < end else end + 8
            continue
        event = event_from_xml(root, name, len(events), options)
        if event is None:
            skipped += 1
        else:
            events.append(event)
        pos = end + 8
    return skipped


def event_from_xml(root: ET.Element, source: str, index: int, options: LoadOptions) -> Event | None:
    """Build an event from one parsed ``<Event>`` element."""
    system = root.find("{*}System")
    if system is None:
        return None
    eid = _event_id(system.findtext("{*}EventID"))
    if eid is None:
        return None
    provider = system.find("{*}Provider")
    provider_name = (provider.get("Name") or provider.get("Guid") or "") if provider is not None else ""
    channel = (system.findtext("{*}Channel") or options.channel or "").strip()
    computer = (system.findtext("{*}Computer") or options.computer or "").strip()
    created = system.find("{*}TimeCreated")
    execution = system.find("{*}Execution")
    security = system.find("{*}Security")
    data: dict[str, str] = {}
    values: list[str] = []
    unnamed = 0
    for section in ("EventData", "UserData"):
        node = root.find("{*}" + section)
        if node is not None:
            unnamed += _flatten(node, data, values)
    layout = "named"
    if values and unnamed == len(values) and apply_layout(eid, values, data):  # values without their names
        layout = "positional"
    message_node = root.find("{*}RenderingInfo/{*}Message")
    message = "".join(message_node.itertext()).strip() if message_node is not None else ""
    return Event(
        parse_time(created.get("SystemTime")) if created is not None else None,
        eid,
        classify(channel, provider_name, eid),
        computer,
        provider_name,
        data,
        values,
        source,
        index,
        (system.findtext("{*}EventRecordID") or "").strip(),
        (security.get("UserID") or "").strip() if security is not None else "",
        (execution.get("ProcessID") or "").strip() if execution is not None else "",
        layout,
        message,
    )


def _flatten(node: ET.Element, data: dict[str, str], values: list[str]) -> int:
    """Collect the payload under ``node``; returns how many items had no name."""
    unnamed = 0
    for item in node:
        if len(item):  # a container such as <EventXML> inside UserData
            unnamed += _flatten(item, data, values)
            continue
        text = (item.text or "").strip()
        values.append(text)
        name = item.get("Name")
        if not name:
            unnamed += 1
            name = f"Data{len(values)}"
        if name not in data or not data[name]:
            data[name] = text
    return unnamed


# --- JSON and CSV ---------------------------------------------------------------------------------

_TIME_KEYS = ("UtcTimestamp", "TimeCreated", "@timestamp", "UtcTime", "TimeGenerated", "Timestamp", "TimeWritten")
_META_KEYS = (
    "eventid",
    "eid",
    "id",
    "event",
    "channel",
    "logname",
    "log",
    "providername",
    "provider",
    "sourcename",
    "source",
    "providerid",
    "computer",
    "machinename",
    "hostname",
    "computername",
    "machine",
    "host",
    "recordid",
    "eventrecordid",
    "recordnumber",
    "entrynumber",
    "userid",
    "securityuserid",
    "processid",
    "executionprocessid",
    "message",
    "formattedmessage",
    "formatdescription",
    "xml",
    "toxml",
    "index",
) + tuple(norm_key(key) for key in _TIME_KEYS)


def _read_json(text: str, name: str, options: LoadOptions, events: list[Event]) -> int:
    skipped = 0
    for index, row in enumerate(_json_rows(text)):
        event = event_from_mapping(row, name, index - skipped, options)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return skipped


def _json_rows(text: str) -> list[Any]:
    stripped = text.lstrip("\ufeff \t\r\n")
    try:
        whole = json.loads(stripped)
    except ValueError:
        whole = None
        rows: list[Any] = []
        decoder = json.JSONDecoder()
        pos = 0
        while True:
            while pos < len(stripped) and stripped[pos] in " \t\r\n":
                pos += 1
            if pos >= len(stripped):
                return rows
            try:
                row, pos = decoder.raw_decode(stripped, pos)  # JSON Lines, or many pretty-printed documents
            except ValueError as exc:
                raise LoadError("not valid JSON") from exc
            rows.append(row)
    if isinstance(whole, list):
        return whole
    if isinstance(whole, dict):
        for key in ("value", "Value", "Events", "events", "data", "Data", "records", "items", "results"):
            if isinstance(whole.get(key), list):
                return whole[key]
        if any(norm_key(key) in {"eventid", "eid", "id"} for key in whole):
            return [whole]
        for value in whole.values():
            if isinstance(value, list) and value and isinstance(value[0], dict):
                return value
    raise LoadError("JSON without a list of events")


def event_from_mapping(row: Any, source: str, index: int, options: LoadOptions) -> Event | None:
    """Build an event from one decoded JSON object or one CSV row."""
    if not isinstance(row, dict):
        return None
    flat: dict[str, tuple[str, Any]] = {}
    for key, value in row.items():
        flat.setdefault(norm_key(str(key)), (str(key), value))

    def first(*names: str) -> Any:
        for name in names:
            if norm_key(name) in flat:
                value = flat[norm_key(name)][1]
                if value is not None and str(value).strip():
                    return value
        return None

    xml = first("Xml", "ToXml")
    if isinstance(xml, str) and "<Event" in xml[:200]:
        try:
            return event_from_xml(ET.fromstring(xml.strip()), source, index, options)
        except ET.ParseError:
            return None
    eid = _event_id(first("EventID", "Id", "EID"))
    if eid is None:
        return None
    stamp = parse_time(first(*_TIME_KEYS))
    channel = str(first("Channel", "LogName", "Log") or options.channel or "").strip()
    provider = str(first("ProviderName", "SourceName", "Source", "Provider", "ProviderId") or "").strip()
    computer = str(
        first("Computer", "MachineName", "HostName", "ComputerName", "Machine") or options.computer or ""
    ).strip()
    data: dict[str, str] = {}
    values: list[str] = []
    for key, value in row.items():
        norm = norm_key(str(key))
        if norm in _META_KEYS:
            continue
        if isinstance(value, dict):
            for inner, item in value.items():
                if not isinstance(item, (dict, list)):
                    data.setdefault(str(inner), _scalar(item))
        elif isinstance(value, list):
            values += [_scalar(item) for item in value]
        elif value is not None:
            data[str(key)] = _scalar(value)
    named = any(key not in {"ReplacementStrings", "Data"} for key in data)
    added = apply_layout(eid, values, data) if values else 0
    if not values and eid in LAYOUTS:  # Event Viewer CSV keeps the values as one ";"-joined column
        for key in ("ReplacementStrings", "Data"):
            joined = data.get(key, "")
            if ";" in joined and apply_layout(eid, joined.split(";"), {}):
                values = [part.strip() for part in joined.split(";")]
                added = apply_layout(eid, values, data)
                break
    return Event(
        stamp,
        eid,
        classify(channel, provider, eid),
        computer,
        provider,
        data,
        values,
        source,
        index,
        str(first("RecordId", "EventRecordId", "RecordNumber") or ""),
        str(first("UserId", "SecurityUserID") or ""),
        str(first("ProcessId", "ExecutionProcessId") or ""),
        "positional" if added and not named else "named",
        str(first("Message", "FormattedMessage") or ""),
    )


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        for key in ("value", "Value"):
            if key in value:
                return _scalar(value[key])
        return json.dumps(value, ensure_ascii=False)
    return str(value).strip()


def _read_csv(text: str, name: str, options: LoadOptions, events: list[Event]) -> int:
    try:
        delimiter = csv.Sniffer().sniff(text[:65536], delimiters=",;\t|").delimiter
    except csv.Error:
        delimiter = ","
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter, restkey="Overflow")
    if not reader.fieldnames:
        raise LoadError("no header row")
    skipped = 0
    for row in reader:
        clean = {key: value for key, value in row.items() if key is not None}
        event = event_from_mapping(clean, name, reader.line_num - 1 - skipped, options)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return skipped


def _event_id(value: Any) -> int | None:
    if value is None:
        return None
    match = re.match(r"\s*(\d{1,6})\b", str(value))
    return int(match.group(1)) if match else None
