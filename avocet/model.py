"""Core data model: one Windows event in its normalised form.

Only :class:`Event` exists per record; everything an analyst sees later is
aggregated from events by :mod:`avocet.analytics`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

#: The logs the rules are written against. Anything else lands in ``other``.
CHANNELS = {
    "security": "Security",
    "system": "System",
    "powershell": "Windows PowerShell",
    "sysmon": "Sysmon",
    "taskscheduler": "Task Scheduler",
    "defender": "Microsoft Defender",
    "wmi": "WMI-Activity",
    "applocker": "AppLocker and Code Integrity",
    "other": "Other logs",
}

#: Logon types with the names Event Viewer gives them.
LOGON_TYPES = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive (RDP)",
    11: "CachedInteractive",
}

_NOISE_ACCOUNT = re.compile(r"^(dwm|umfd)-\d+$", re.I)
_CGANAT = ipaddress.ip_network("100.64.0.0/10")
_EPOCH = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})?$")
_LOOSE = ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d.%m.%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S")


def norm_key(name: str) -> str:
    """Field name without case, spaces, underscores or dashes.

    ``Old Value``, ``old_value`` and ``OLD-VALUE`` are the same field. Exports rename freely
    (EvtxECmd strips spaces, PowerShell keeps them) and the rules should not have to care.
    """
    return name.strip().lower().replace(" ", "").replace("_", "").replace("-", "")


def classify(channel: str, provider: str, eid: int = 0) -> str:
    """Channel key for a record, from its channel name or, failing that, its provider."""
    name = channel.lower()
    source = provider.lower()
    if "sysmon" in name or "sysmon" in source:
        return "sysmon"
    if "defender" in name or "defender" in source:
        return "defender"
    if "powershell" in name or "powershell" in source:
        return "powershell"
    if "applocker" in name or "codeintegrity" in name or "applocker" in source or "codeintegrity" in source:
        return "applocker"
    if "taskscheduler" in name or "task scheduler" in source:
        return "taskscheduler"
    if "wmi-activity" in name or "wmi-activity" in source:
        return "wmi"
    if name == "security" or name.endswith("/security") or "security-auditing" in source:
        return "security"
    if (
        name == "system"
        or name.endswith("/system")
        or source in {"service control manager", "microsoft-windows-eventlog"}
    ):
        return "system"
    if not name and eid in {4624, 4625, 4648, 4672, 4688, 4698, 4720, 4726, 4768, 4769, 4771, 1102}:
        return "security"
    return "other"


def parse_time(value: Any) -> datetime | None:
    """UTC datetime from the timestamp shapes found in exports, or ``None`` when unreadable."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _epoch(value)
    text = str(value).strip()
    if not text or text in {"-", "null", "None", "NaN"}:
        return None
    epoch = _EPOCH.match(text)  # PowerShell 5.1 ConvertTo-Json
    if epoch:
        return _epoch(int(epoch.group(1)) / 1000)
    if re.fullmatch(r"-?\d{12,13}(\.\d+)?", text):  # epoch milliseconds
        return _epoch(float(text) / 1000)
    if re.fullmatch(r"-?\d{9,10}(\.\d+)?", text):  # epoch seconds
        return _epoch(float(text))
    iso = _ISO.match(text)
    if iso:
        year, month, day, hour, minute, second = (int(iso.group(i)) for i in range(1, 7))
        micro = int((iso.group(7) or "")[:6].ljust(6, "0"))
        zone = iso.group(8) or ""
        try:
            stamp = datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone.utc)
            if zone and zone not in {"Z", "z"}:
                sign = -1 if zone[0] == "-" else 1
                digits = zone[1:].replace(":", "")
                stamp -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
            return stamp
        except ValueError:
            return None
    for fmt in _LOOSE:  # Event Viewer CSV exports use the locale's format
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _epoch(seconds: float) -> datetime | None:
    try:
        return datetime.fromtimestamp(seconds, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def split_account(name: str, domain: str = "") -> tuple[str, str]:
    """``(user, domain)`` from ``DOMAIN\\user``, ``user@domain`` or two separate fields."""
    name = (name or "").strip()
    domain = (domain or "").strip()
    if "\\" in name:
        domain, name = name.split("\\", 1)
    elif "@" in name:
        name, domain = name.rsplit("@", 1)
    if domain in {"-", ""}:
        domain = ""
    return name, domain


def is_machine_account(user: str) -> bool:
    """Computer accounts (trailing ``$``), the service identities and the session-manager accounts."""
    user = (user or "").strip()
    if not user:
        return False
    return (
        user.endswith("$")
        or user.lower() in {"system", "local service", "network service"}
        or bool(_NOISE_ACCOUNT.match(user))
    )


def is_public(address: str) -> bool:
    """True for an address that is neither private, loopback, link-local, shared nor reserved."""
    try:
        parsed = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if parsed.version == 6 and parsed.ipv4_mapped:  # ::ffff:10.0.0.1 is what it maps to
        parsed = parsed.ipv4_mapped
    if (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_unspecified
        or parsed.is_multicast
        or parsed.is_reserved
    ):
        return False
    return not (parsed.version == 4 and parsed in _CGANAT)


def is_address(address: str) -> bool:
    try:
        ipaddress.ip_address(address.split("%")[0])
        return True
    except ValueError:
        return False


def hex_int(text: str) -> int:
    """A field Windows writes in hexadecimal (``0x1010``, ``0xC000006A``) as an int; ``0`` when it is not."""
    text = (text or "").strip().lower()
    try:
        return int(text[2:] if text.startswith("0x") else text, 16)
    except ValueError:
        return 0


def logon_type_name(text: str) -> str:
    try:
        return LOGON_TYPES.get(int(text), f"type {text}")
    except ValueError:
        return "unknown type"


@dataclass(slots=True)
class Event:
    """One record of a log, as the source wrote it. Fields that do not apply are empty."""

    time: datetime | None  # UTC when the export had a usable timestamp
    eid: int
    channel: str  # key into CHANNELS
    computer: str
    provider: str
    data: dict[str, str]  # payload fields as named in the export
    values: list[str]  # the same payload in positional order
    source: str  # file the event was read from
    index: int  # position of the event in that file
    record_id: str = ""
    sid: str = ""  # System/Security/UserID: who the system section says raised the event
    process_id: str = ""
    layout: str = "named"  # "positional" when field names were reconstructed from the value order
    message: str = ""  # rendered message, when the export kept one
    keys: dict[str, str] = field(default_factory=dict, repr=False)  # normalised field name -> value

    def __post_init__(self) -> None:
        self.keys = {norm_key(name): value for name, value in self.data.items()}

    def get(self, *names: str, default: str = "") -> str:
        """First non-empty field among ``names``; the lookup ignores case, spaces, ``_`` and ``-``."""
        for name in names:
            value = self.keys.get(norm_key(name))
            if value and value.strip():
                return value.strip()
        return default

    def pos(self, index: int) -> str:
        return self.values[index].strip() if index < len(self.values) else ""

    def text(self) -> str:
        """Every payload value joined, for keyword scans."""
        return " ".join(value for value in self.values if value and value.strip() != "-")

    @property
    def ref(self) -> str:
        """Where to find the event again: the file and its record number."""
        return f"{self.source} #{self.record_id or self.index + 1}"

    @property
    def label(self) -> str:
        return f"{CHANNELS.get(self.channel, self.channel)} {self.eid}"

    @property
    def host(self) -> str:
        return self.computer or "(no computer name)"

    @property
    def subject_user(self) -> str:
        return split_account(self.get("SubjectUserName"), self.get("SubjectDomainName"))[0]

    @property
    def target_user(self) -> str:
        return split_account(self.get("TargetUserName"), self.get("TargetDomainName"))[0]

    @property
    def account(self) -> str:
        """``DOMAIN\\user`` for the account the event is about, when the domain is known."""
        user, domain = split_account(self.get("TargetUserName"), self.get("TargetDomainName"))
        return f"{domain}\\{user}" if domain else user

    @property
    def subject(self) -> str:
        user, domain = split_account(self.get("SubjectUserName"), self.get("SubjectDomainName"))
        return f"{domain}\\{user}" if domain else user

    @property
    def logon_type(self) -> int:
        try:
            return int(self.get("LogonType"))
        except ValueError:
            return 0

    @property
    def actor(self) -> str:
        """The identity that did something: subject account, else the SID from the system section."""
        user = self.subject_user
        if user:
            return user
        return self.sid if self.sid else ""
