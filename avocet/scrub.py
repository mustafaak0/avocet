"""Pseudonyms for the identities a report would otherwise name (``--anonymize``).

Hosts, user accounts, domains, addresses and domain SIDs taken from the logs are replaced by stable
pseudonyms, so a report can go into a ticket, and two reports from the same salt still line up.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable

from avocet.analytics.base import WELL_KNOWN
from avocet.model import Event, is_address, split_account

_USER_FIELDS = (
    "TargetUserName",
    "SubjectUserName",
    "User",
    "SourceUser",
    "TargetUser",
    "Detection User",
    "SamAccountName",
    "UserName",
    "Remediation User",
)
_DOMAIN_FIELDS = ("TargetDomainName", "SubjectDomainName")
_HOST_FIELDS = ("Computer", "WorkstationName", "SourceHostname", "DestinationHostname")
_ADDRESS_FIELDS = ("IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress")
_SID_FIELDS = ("TargetUserSid", "SubjectUserSid", "MemberSid", "TargetSid", "SourceSid")
#: Names that identify nobody: the domains every Windows host has, and the groups every Windows host has.
_BUILTIN = frozenset(
    {
        "",
        "-",
        "nt authority",
        "builtin",
        "nt service",
        "window manager",
        "local",
        "nt virtual account",
        "iis apppool",
        "service",
        "system",
        "machine",
        "administrators",
        "users",
        "guests",
        "everyone",
        "authenticated users",
        "domain users",
        "domain admins",
        "enterprise admins",
        "backup operators",
        "remote desktop users",
        "schema admins",
    }
)
_DOMAIN_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+", re.I)
_MAX_TOKENS = 4000


class Scrubber:
    """Replaces identities taken from the logs with numbered or hashed pseudonyms."""

    def __init__(self, events: list[Event], salt: str = "avocet") -> None:
        self.salt = salt
        users: set[str] = set()
        domains: set[str] = set()
        hosts: set[str] = set()
        addresses: set[str] = set()
        authorities: set[str] = set()
        for event in events:
            if event.computer:
                hosts.add(event.computer.lower())
            for field in _USER_FIELDS:
                user, domain = split_account(event.get(field))
                if (
                    user
                    and user.lower() not in _BUILTIN
                    and user.lower() not in WELL_KNOWN
                    and not user.endswith("$")
                    and len(user) > 2
                    and not user.isdigit()
                ):
                    users.add(user.lower())
                if domain and domain.lower() not in _BUILTIN:
                    domains.add(domain.lower())
            for field in _DOMAIN_FIELDS:
                domain = event.get(field)
                if domain and domain.lower() not in _BUILTIN:
                    domains.add(domain.lower())
            for field in _HOST_FIELDS:
                host = event.get(field)
                if host and len(host) > 2 and host.lower() != "null":
                    hosts.add(host.lower())
            for field in _ADDRESS_FIELDS:
                value = event.get(field)
                if value and is_address(value) and not _loopback(value):
                    addresses.add(value)
            for sid in [event.sid, *(event.get(field) for field in _SID_FIELDS)]:
                found = _DOMAIN_SID.match(sid)  # the domain part only; the account number after it stays
                if found:
                    authorities.add(found.group(0).lower())
        hosts -= users
        domains -= hosts | users
        tokens: dict[str, str] = {}
        for kind, names in (("host", hosts), ("domain", domains), ("user", users)):
            for index, name in enumerate(sorted(names), 1):
                tokens[name] = f"{kind}-{index:02d}"
        for host in sorted(hosts):  # a fully qualified host is also written as its short name, and as a machine account
            if "." in host:
                tokens.setdefault(host.split(".", 1)[0], tokens[host])
        for address in addresses:
            tokens[address.lower()] = _pseudo_address(address, salt)
        self._authorities = {authority: _pseudo_authority(authority, salt) for authority in sorted(authorities)}
        ordered = sorted(tokens.items(), key=lambda pair: len(pair[0]), reverse=True)[:_MAX_TOKENS]
        self.size = len(ordered)
        self._lookup = dict(ordered)
        body = "|".join(re.escape(name) for name, _ in ordered)
        self.pattern = re.compile(r"(?<![\w$.\-])(?:" + body + r")(?![\w.\-])", re.I) if ordered else None

    def scrub(self, text: str) -> str:
        """The text with every known identity replaced."""
        if not text:
            return text
        if self.pattern:
            text = self.pattern.sub(lambda found: self._lookup[found.group(0).lower()], text)
        if self._authorities:  # the domain part of a SID, whatever account number follows it
            text = _DOMAIN_SID.sub(lambda found: self._authorities.get(found.group(0).lower(), found.group(0)), text)
        return text


def _loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return False


def _digest(salt: str, value: str, length: int) -> bytes:
    return hashlib.sha256(f"{salt}\x00{value}".encode()).digest()[:length]


def _pseudo_address(address: str, salt: str) -> str:
    try:
        parsed = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return "address-x"
    if parsed.version == 4:
        a, b, c = _digest(salt, address.lower(), 3)
        return f"10.{a % 256}.{b % 256}.{c % 254 + 1}"
    word = int.from_bytes(_digest(salt, address.lower(), 6), "big")
    return f"fd00::{word:x}"


def _pseudo_authority(sid: str, salt: str) -> str:
    a, b, c = (int.from_bytes(_digest(salt, part, 4), "big") % 900_000_000 + 1_000_000_000 for part in ("a", "b", "c"))
    return f"S-1-5-21-{a}-{b}-{c}"


def scrubber(events: list[Event], salt: str = "avocet") -> Callable[[str], str]:
    """A ``scrub(text)`` function."""
    return Scrubber(events, salt).scrub
