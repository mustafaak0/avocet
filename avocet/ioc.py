"""Bring-your-own indicators: addresses, domains and file hashes matched against the loaded logs.

Defanged indicators (``hxxp://evil[.]com``) are read as written. A line may carry a comment after ``#``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_HASH = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)
_DOMAIN = re.compile(r"^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)
#: File extensions that make a dotted name a file, not a host.
_FILES = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "pdf",
        "txt",
        "log",
        "csv",
        "json",
        "xml",
        "evtx",
        "zip",
        "rar",
        "7z",
        "ps1",
        "bat",
        "cmd",
        "vbs",
        "js",
        "hta",
        "lnk",
        "iso",
        "img",
        "png",
        "jpg",
        "gif",
        "py",
        "jar",
        "msi",
        "tmp",
        "bak",
        "dat",
        "bin",
        "cab",
        "html",
        "htm",
        "php",
        "asp",
        "aspx",
        "jsp",
    }
)


@dataclass(frozen=True)
class Indicator:
    kind: str  # ip | domain | hash
    value: str  # normalised: canonical address, lower-case domain, lower-case digest
    raw: str  # as written in the file


def refang(text: str) -> str:
    """Undo the defanging people use to make an indicator unclickable."""
    text = text.strip().lower()
    for defanged, real in (("hxxps://", "https://"), ("hxxp://", "http://"), ("hxtp://", "http://")):
        text = text.replace(defanged, real)
    return re.sub(
        r"\[(\.|://|@)\]|\(\.\)|\{\.\}", lambda found: {"[://]": "://", "[@]": "@"}.get(found.group(0), "."), text
    )


def canonical(address: str) -> str:
    try:
        parsed = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return address
    if parsed.version == 6 and parsed.ipv4_mapped:
        parsed = parsed.ipv4_mapped
    return str(parsed)


def classify(token: str) -> Indicator | None:
    """The indicator a token is, or ``None`` when it is not one."""
    token = token.strip(" '\"`<>")
    if not token:
        return None
    if token.startswith(("http://", "https://")):
        inner = classify(urlsplit(token).hostname or "")
        return Indicator(inner.kind, inner.value, token) if inner else None
    try:
        address = ipaddress.ip_address(token.split("%")[0])
    except ValueError:
        address = None
    if address is not None:
        return Indicator("ip", canonical(token), token)
    if _HASH.match(token) and not re.fullmatch(r"\d+", token):
        return Indicator("hash", token.lower(), token)
    if _DOMAIN.match(token) and token.rsplit(".", 1)[-1].lower() not in _FILES and not re.match(r"^[\d.]+$", token):
        return Indicator("domain", token.lower().rstrip("."), token)
    return None


def parse(text: str) -> tuple[list[Indicator], list[str]]:
    """Indicators from the text of an indicator file, and the tokens that were not indicators."""
    found: dict[tuple[str, str], Indicator] = {}
    rejected: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split("#", 1)[0].strip()
        if not body or body.startswith(("//", ";")):
            continue
        for token in re.split(r"[\s,;|]+", body):
            indicator = classify(refang(token))
            if indicator:
                found.setdefault((indicator.kind, indicator.value), indicator)
            else:
                rejected.append(f"line {number}: {token[:50]}")
    return list(found.values()), rejected


def _alternation(values: list[str], prefix: str = "") -> re.Pattern | None:
    if not values:
        return None
    ordered = sorted(values, key=len, reverse=True)
    return re.compile(r"(?<![\w.-])" + prefix + "(?:" + "|".join(map(re.escape, ordered)) + r")(?![\w-])", re.I)


class IndicatorSet:
    """The indicators of one file, with the lookups the matching rule needs."""

    def __init__(self, indicators: list[Indicator]) -> None:
        self.all = indicators
        self.ips = {indicator.value: indicator for indicator in indicators if indicator.kind == "ip"}
        self.hashes = {indicator.value: indicator for indicator in indicators if indicator.kind == "hash"}
        self.domains = {indicator.value: indicator for indicator in indicators if indicator.kind == "domain"}
        self._text_ip = _alternation(list(self.ips))
        self._text_domain = _alternation(list(self.domains), prefix=r"(?:[\w-]+\.)*")

    def __len__(self) -> int:
        return len(self.all)

    def match_ip(self, address: str) -> Indicator | None:
        return self.ips.get(canonical(address.strip("[]")))

    def match_host(self, host: str) -> Indicator | None:
        parts = host.lower().rstrip(".").split(".")
        for start in range(len(parts)):
            indicator = self.domains.get(".".join(parts[start:]))
            if indicator:
                return indicator
        return None

    def match_hashes(self, digests: dict[str, str]) -> list[Indicator]:
        return [self.hashes[digest] for digest in digests.values() if digest in self.hashes]

    def in_text(self, text: str) -> list[Indicator]:
        """Indicators that appear as whole names in a command line or script block."""
        found: list[Indicator] = []
        for pattern, lookup in ((self._text_ip, self.ips.get), (self._text_domain, self.match_host)):
            if pattern is None:
                continue
            for matched in pattern.finditer(text):
                name = matched.group(0).lower()
                indicator = lookup(name)
                if indicator and indicator not in found:
                    found.append(indicator)
        return found
