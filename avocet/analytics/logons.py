"""Logon rules: brute force, spraying, the logon that got in, and where logons came from."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

from avocet.analytics.base import (
    Context,
    analyzer,
    bursts,
    counts_by,
    group,
    make,
    route,
    rule,
    since,
    timed,
    well_known,
)
from avocet.model import Event, hex_int, is_address, is_machine_account, is_public, logon_type_name
from avocet.util import listing

SHARE_WRITE = rule(
    "A1008",
    "File written over an administrative share",
    "info",
    "logon",
    "A remote account wrote to ADMIN$ or a drive-letter share (5145): one alert per host, account and share.",
    "Executable and script files written this way are reported as high: that is PsExec, remote tool copies "
    "and malware staging. Other files are listed for context.",
    ("T1021.002", "T1105"),
    "Backup, inventory and deployment agents; administrators copying files by hand.",
    ("Security 5145",),
)
#: Access bits that mean the file was changed rather than read.
_WRITE_BITS = 0x2 | 0x4 | 0x10 | 0x100 | 0x10000
_CODE_EXT = frozenset(
    {
        "exe",
        "dll",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "js",
        "jse",
        "wsf",
        "hta",
        "scr",
        "com",
        "cpl",
        "msi",
        "lnk",
        "sys",
        "jar",
        "py",
    }
)

GUESSING = rule(
    "A1001",
    "Password guessing",
    "medium",
    "logon",
    "Many failed logons for one account on one host, in a burst or sustained across the export.",
    "Check whether the account then logged on (A1003), whether it is a service account with a stale password, "
    "and where the source address sits in the network. Lockout policy stops plain guessing; a slow rate over "
    "hours is the pattern that gets past it.",
    ("T1110.001",),
    "Service accounts with rotated passwords, saved credentials on a re-imaged workstation, scheduled tasks and "
    "mapped drives that still carry an old password.",
    ("Security 4625",),
)
BRUTE_SOURCE = rule(
    "A1002",
    "Brute force from one source",
    "medium",
    "logon",
    "One address or workstation failing logons against one host, against one account or many.",
    "Identify the owner of the source address. Many accounts with one or two attempts each is a spray: look for "
    "the one account that did not produce a 4625, then its successful logons (A1003).",
    ("T1110", "T1110.003"),
    "A misconfigured application retrying with an expired password, a monitoring or backup system after a "
    "password change, a user with a stale mapped drive.",
    ("Security 4625",),
)
SUCCESS_AFTER = rule(
    "A1003",
    "Successful logon after failures",
    "critical",
    "logon",
    "An account that failed to log in several times then logged on, from the same source, shortly after.",
    "Treat the account as compromised: look at everything it did after the successful logon (A1006, A1007, "
    "process creation, ticket requests) and reset its credentials from a session that is not the suspect one.",
    ("T1110",),
    "A user who mistyped their password several times and then got it right. The pattern alone does not tell the "
    "two apart; the source, the time of day and what followed do.",
    ("Security 4624", "Security 4625"),
)
NTLM = rule(
    "A1004",
    "NTLM network logon for a user account",
    "low",
    "logon",
    "A user (not a computer) authenticated over the network with NTLM rather than Kerberos.",
    "NTLM is how a stolen hash is used (pass-the-hash): no password is needed. Correlate with the source "
    "workstation and the processes started after the logon. NTLMv1 in particular should not exist on a modern "
    "network; the label says when it does.",
    ("T1550.002",),
    "Ubiquitous on networks that never disabled NTLM: file shares, IIS with Windows authentication, SQL Server, "
    "print servers, scheduled tasks with stored credentials.",
    ("Security 4624", "Security 4776"),
)
PUBLIC_LOGON = rule(
    "A1005",
    "Logon from a public address",
    "high",
    "logon",
    "A network or RemoteInteractive (RDP) logon whose source address is on the public internet.",
    "Confirm whether the host is meant to be reachable from the internet (a jump server, a published RDS "
    "collection, a VPN concentrator that passes real addresses through). If it is not, this is exposure.",
    ("T1021.001", "T1078"),
    "A VPN or reverse proxy that forwards client addresses, a NAT rule publishing RDP, a cloud-hosted "
    "workstation, a monitoring appliance that probes from a public range.",
    ("Security 4624",),
)
SPREAD = rule(
    "A1006",
    "Account active on many hosts or from many addresses",
    "medium",
    "logon",
    "One account with interactive, network or RDP logons on several hosts, or from many source addresses.",
    "Compare with what the account normally does. A spread across hosts after a brute-force alert or a new "
    "account creation is lateral movement; a helpdesk or backup account may legitimately look like this.",
    ("T1078", "T1021"),
    "Domain administrators, helpdesk staff, backup and inventory agents, the account a deployment tool uses.",
    ("Security 4624",),
)
ADMIN_SHARE = rule(
    "A1007",
    "Administrative share access",
    "info",
    "logon",
    "A remote account opened a share named ADMIN$ or a drive letter (C$, D$ ...).",
    "Remote administration over SMB is normal for management tools and for PsExec-style execution. One account "
    "reaching administrative shares on many hosts in a short time is the pattern to look at; the label says "
    "when that happens.",
    ("T1021.002",),
    "Backup, inventory and deployment agents, administrators opening a share by hand, antivirus.",
    ("Security 5140",),
)

ANON_LOCAL = rule(
    "A1009",
    "Anonymous logon from the host itself",
    "medium",
    "logon",
    "An ANONYMOUS LOGON network logon whose source is the host's own loopback address.",
    "This is the fingerprint of a token-impersonation exploit (JuicyPotato, RoguePotato, GodPotato and their "
    "kin), or of a service accepting anonymous local calls. Check the process the logon names and what "
    "started right after it.",
    ("T1134.001", "T1548.002"),
    "Services that accept anonymous local calls during normal operation: IIS with anonymous authentication, "
    "older COM components, print-spooler callbacks.",
    ("Security 4624",),
)

_ADMIN_SHARE = re.compile(r"^\\\\[^\\]+\\(admin|[a-z])\$$", re.I)
_INTERACTIVE = {2, 3, 10}


def source_of(event: Event) -> str:
    """Where a logon came from: the address when the log has one, else the workstation name."""
    address = event.get("IpAddress")
    if address and is_address(address):
        return address
    workstation = event.get("WorkstationName")
    return "" if workstation in {"", "-"} else workstation


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return False


def _account(event: Event) -> str:
    return event.target_user.lower()


def _logon_evidence(events: list[Event], window: int) -> list[str]:
    return [
        f"logon types: {counts_by(events, lambda event: logon_type_name(event.get('LogonType')))}",
        f"failure reasons: {counts_by(events, lambda event: event.get('SubStatus') or event.get('FailureReason'))}",
        f"sources: {listing(Counter(source for source in map(source_of, events) if source))}",
        f"peak rate: {bursts(events, window, 0)[0]} within {window // 60} minutes",
    ]


@analyzer
def password_guessing(ctx: Context) -> list:
    alerts = []
    for (host, account), events in group(
        ctx.select("security", 4625), lambda event: (event.host, _account(event))
    ).items():
        if not account or account == "-" or well_known(account) or is_machine_account(account):
            continue
        peak, _ = bursts(events, ctx.options.window, ctx.options.failures)
        if peak < ctx.options.failures and len(events) < ctx.options.total:
            continue
        alerts.append(
            make(
                GUESSING,
                host=host,
                actor=account,
                summary=f"{len(events)} failed logons for {account}",
                label="" if peak >= ctx.options.failures else "sustained across the export",
                evidence=[
                    f"{len(events)} failed logons for {account} {route(events)}",
                    *_logon_evidence(events, ctx.options.window),
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def brute_force_from_source(ctx: Context) -> list:
    alerts = []
    for (host, source), events in group(
        ctx.select("security", 4625), lambda event: (event.host, source_of(event))
    ).items():
        if not source:
            continue
        accounts = Counter(_account(event) for event in events)
        peak, _ = bursts(events, ctx.options.window, ctx.options.brute)
        spraying = len(accounts) >= ctx.options.spray and accounts.most_common(1)[0][1] <= 3
        if peak < ctx.options.brute and len(events) < ctx.options.brute_total and not spraying:
            continue
        alerts.append(
            make(
                BRUTE_SOURCE,
                host=host,
                actor=source,
                target=listing(accounts, 8),
                summary=f"{len(events)} failed logons from {source} against {len(accounts)} account(s)",
                severity="high" if spraying else "",
                label="password spraying"
                if spraying
                else ("" if peak >= ctx.options.brute else "sustained across the export"),
                evidence=[
                    f"{len(events)} failed logons from {source} {route(events)}",
                    f"accounts tried: {listing(accounts, 8)}",
                    *_logon_evidence(events, ctx.options.window),
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def success_after_failures(ctx: Context) -> list:
    alerts = []
    successes = group(ctx.select("security", 4624), lambda event: (event.host, _account(event)))
    for key, failures in group(ctx.select("security", 4625), lambda event: (event.host, _account(event))).items():
        if len(failures) < ctx.options.after or well_known(key[1]):
            continue
        first = min(event.time for event in failures)
        last = max(event.time for event in failures)
        origin = Counter(source for source in map(source_of, failures) if source).most_common(1)
        for success in successes.get(key, []):
            if not first <= success.time <= since(last, ctx.options.grace):
                continue
            same = source_of(success) == origin[0][0] if origin and source_of(success) else None
            alerts.append(
                make(
                    SUCCESS_AFTER,
                    host=success.host,
                    actor=success.target_user,
                    target=source_of(success),
                    summary=f"{success.target_user} logged on after {len(failures)} failed attempts",
                    label="" if same is not False else "from a different source",
                    evidence=[
                        f"{len(failures)} failed logons for {success.target_user} from {origin[0][0] if origin else 'unknown'} {route(failures)}",
                        f"successful {logon_type_name(success.get('LogonType'))} logon from {source_of(success) or 'console'} at {success.time:%Y-%m-%d %H:%M:%S}",
                        f"logon process {success.get('LogonProcessName')}, package {success.get('AuthenticationPackageName')}",
                    ],
                    **timed([*failures, success]),
                )
            )
    return alerts


@analyzer
def ntlm_network_logons(ctx: Context) -> list:
    alerts = []
    for (host, account), events in group(
        ctx.select("security", 4624), lambda event: (event.host, event.target_user.lower())
    ).items():
        if not account or well_known(account):
            continue
        events = [
            event
            for event in events
            if event.logon_type == 3
            and (
                event.get("AuthenticationPackageName").lower().startswith("ntlm")
                or event.get("LmPackageName").lower().startswith("ntlm")
            )
        ]
        if not events:
            continue
        v1 = any("v1" in event.get("LmPackageName").lower() for event in events)
        alerts.append(
            make(
                NTLM,
                host=host,
                actor=events[0].account,
                summary=f"{len(events)} NTLM network logons for {events[0].account}",
                severity="medium" if v1 else "",
                label="NTLMv1 in use" if v1 else "",
                evidence=[
                    f"{len(events)} type 3 (Network) logons {route(events)}",
                    f"packages: {counts_by(events, lambda event: event.get('LmPackageName'))}",
                    f"sources: {listing(Counter(source for source in map(source_of, events) if source))}",
                    f"workstations: {listing(Counter(event.get('WorkstationName') for event in events if event.get('WorkstationName')))}",
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def public_logons(ctx: Context) -> list:
    alerts = []
    for (host, account, address, logon_type), events in group(
        ctx.select("security", 4624),
        lambda event: (event.host, event.account, event.get("IpAddress"), event.logon_type),
    ).items():
        if logon_type not in (3, 10) or not is_public(address):
            continue
        alerts.append(
            make(
                PUBLIC_LOGON,
                host=host,
                actor=account,
                target=address,
                summary=f"{logon_type_name(str(logon_type))} logon for {account} from public address {address}",
                evidence=[
                    f"{len(events)} logons {route(events)}",
                    f"logon process {events[0].get('LogonProcessName')}, package {events[0].get('AuthenticationPackageName')}",
                    f"process {events[0].get('ProcessName') or '-'}",
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def account_spread(ctx: Context) -> list:
    alerts = []
    logons = [
        event
        for event in ctx.select("security", 4624)
        if event.logon_type in _INTERACTIVE
        and not well_known(event.target_user)
        and not is_machine_account(event.target_user)
    ]
    for _account, events in group(logons, lambda event: event.target_user.lower()).items():
        hosts = {event.host for event in events}
        addresses = {source for source in map(source_of, events) if source and is_address(source)}
        if len(hosts) < ctx.options.hosts and len(addresses) < ctx.options.sources:
            continue
        label = f"on {len(hosts)} hosts" if len(hosts) >= ctx.options.hosts else f"from {len(addresses)} addresses"
        alerts.append(
            make(
                SPREAD,
                host=", ".join(sorted(hosts)[:4]) + (" ..." if len(hosts) > 4 else ""),
                actor=events[0].account,
                summary=f"{events[0].account} logged on to {len(hosts)} host(s) from {len(addresses)} address(es)",
                label=label,
                evidence=[
                    f"{len(events)} logons {route(events)}",
                    f"hosts: {listing(sorted(hosts), 8)}",
                    f"logon types: {counts_by(events, lambda event: logon_type_name(event.get('LogonType')))}",
                    f"addresses: {listing(sorted(addresses), 8)}",
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def admin_shares(ctx: Context) -> list:
    alerts = []
    shares = [event for event in ctx.select("security", 5140) if _ADMIN_SHARE.match(event.get("ShareName"))]
    for (_account, share), events in group(
        shares, lambda event: (event.subject.lower(), event.get("ShareName").rsplit("\\", 1)[-1].upper())
    ).items():
        hosts = sorted({event.host for event in events})
        alerts.append(
            make(
                ADMIN_SHARE,
                host=", ".join(hosts[:4]) + (" ..." if len(hosts) > 4 else ""),
                actor=events[0].subject,
                target=share,
                summary=f"{events[0].subject} opened {share} on {len(hosts)} host(s)",
                severity="medium" if len(hosts) >= ctx.options.hosts else "",
                label="one account on many hosts" if len(hosts) >= ctx.options.hosts else "",
                evidence=[
                    f"{len(events)} share accesses {route(events)}",
                    f"hosts: {listing(hosts, 8)}",
                    f"addresses: {listing(Counter(event.get('IpAddress') for event in events if event.get('IpAddress')))}",
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def admin_share_writes(ctx: Context) -> list:
    alerts = []
    writes = [
        event
        for event in ctx.select("security", 5145)
        if _ADMIN_SHARE.match(event.get("ShareName")) and hex_int(event.get("AccessMask")) & _WRITE_BITS
    ]
    for (host, _account, share), events in group(
        writes, lambda event: (event.host, event.subject.lower(), event.get("ShareName").rsplit("\\", 1)[-1].upper())
    ).items():
        names = Counter(
            event.get("RelativeTargetName") for event in events if event.get("RelativeTargetName") not in {"", "\\"}
        )
        code = [name for name in names if name.rsplit(".", 1)[-1].lower() in _CODE_EXT]
        alerts.append(
            make(
                SHARE_WRITE,
                host=host,
                actor=events[0].subject,
                target=share,
                summary=f"{len(events)} file(s) written to {share} by {events[0].subject}",
                severity="high" if code else "",
                label=f"executables written: {listing(code[:3], 3)}" if code else "",
                evidence=[
                    f"written: {listing(names, 8)}",
                    f"from {listing(Counter(event.get('IpAddress') for event in events if event.get('IpAddress')))}",
                    route(events),
                ],
                **timed(events, 6),
            )
        )
    return alerts


@analyzer
def anonymous_local_logons(ctx: Context) -> list:
    alerts = []
    events = [
        event
        for event in ctx.select("security", 4624)
        if event.target_user.upper() == "ANONYMOUS LOGON"
        and event.logon_type == 3
        and is_loopback(event.get("IpAddress"))
    ]
    for (host, address), items in group(events, lambda event: (event.host, event.get("IpAddress"))).items():
        alerts.append(
            make(
                ANON_LOCAL,
                host=host,
                target=address,
                summary=f"{len(items)} anonymous network logon(s) from {address}",
                evidence=[
                    f"logon process {listing(Counter(event.get('LogonProcessName') for event in items))}",
                    f"packages: {listing(Counter(event.get('LmPackageName') for event in items))}",
                    route(items),
                ],
                **timed(items, 4),
            )
        )
    return alerts
