"""Discovery rules: account, system and Active Directory reconnaissance by command line."""

from __future__ import annotations

from collections import Counter

from avocet.analytics.base import Context, analyzer, bursts, group, make, rule, timed
from avocet.analytics.commands import (
    AD_RECON,
    DISCOVERY_ACCOUNT,
    DISCOVERY_SYSTEM,
    command_alerts,
    describe_commands,
    norm,
)
from avocet.util import listing

ACCOUNT_DISCOVERY = rule(
    "A1601",
    "Account and group discovery",
    "info",
    "discovery",
    "Commands that list users, groups and domain memberships: net user, whoami, dsquery, the AD cmdlets.",
    "Administrators and inventory scripts run these all day, so single commands are context. A burst of "
    "different commands from one user on one host in a short time is someone mapping the environment, and "
    "is reported as medium.",
    ("T1087", "T1069"),
    "Login scripts, software inventory, helpdesk staff, Group Policy scripts.",
    ("Security 4688", "Sysmon 1"),
)
SYSTEM_DISCOVERY = rule(
    "A1602",
    "System and network discovery",
    "info",
    "discovery",
    "Commands that map the host and the network: ipconfig, systeminfo, net view, netstat, nltest, WMI system queries.",
    "The same reading as A1601: single commands are context, a burst is reconnaissance. On a server, "
    "'net view' and 'nltest' by a non-service account are worth a second look.",
    ("T1016", "T1018", "T1033", "T1082", "T1049", "T1135"),
    "Diagnostics scripts, monitoring agents, administrators troubleshooting by hand.",
    ("Security 4688", "Sysmon 1"),
)
AD_RECON_TOOL = rule(
    "A1603",
    "Domain reconnaissance tooling",
    "high",
    "discovery",
    "BloodHound, SharpHound, PowerView, Rubeus, Seatbelt, AdFind or WinPEAS started, or their names in a script block.",
    "These tools have no administrative use. An attacker who ran them knows the domain's admin paths within "
    "minutes: check what account ran the tool and which hosts it collected from.",
    ("T1087.002", "T1069.002", "T1482"),
    "A purple-team run with a tool that marks its own command lines, a detection test.",
    ("Security 4688", "Sysmon 1", "PowerShell 4104", "Task Scheduler 200"),
)


def _discovery(ctx: Context, rule_id: str, signatures: list) -> list:
    alerts = []
    for (host, user), commands in group(
        [command for command in ctx.commands() if matches_any(command.text, signatures)],
        lambda command: (command.event.host, command.user.lower()),
    ).items():
        peak, _ = bursts([command.event for command in commands], ctx.options.window, ctx.options.burst)
        tools = Counter(label for command in commands for label in _labels(command.text, signatures))
        alerts.append(
            make(
                rule_id,
                host=host,
                actor=user or "unknown",
                summary=f"{len(commands)} discovery command(s) by {user or 'an unknown user'}",
                severity="medium" if peak >= ctx.options.burst else "",
                label=f"a burst: {peak} commands within {ctx.options.window // 60} minutes"
                if peak >= ctx.options.burst
                else "",
                evidence=[*describe_commands(commands, 4), f"tools: {listing(tools, 8)}"],
                **timed([command.event for command in commands], 4),
            )
        )
    return alerts


def matches_any(text: str, signatures: list) -> bool:
    return any(pattern.search(text) for pattern, _ in signatures)


def _labels(text: str, signatures: list) -> list[str]:
    return [label for pattern, label in signatures if pattern.search(text) and label]


@analyzer
def account_discovery(ctx: Context) -> list:
    return _discovery(ctx, ACCOUNT_DISCOVERY, DISCOVERY_ACCOUNT)


@analyzer
def system_discovery(ctx: Context) -> list:
    return _discovery(ctx, SYSTEM_DISCOVERY, DISCOVERY_SYSTEM)


@analyzer
def domain_recon_tools(ctx: Context) -> list:
    alerts = []
    for (host, _, label), commands in command_alerts(ctx, AD_RECON).items():
        alerts.append(
            make(
                AD_RECON_TOOL,
                host=host,
                actor=commands[0].image,
                summary=f"{label} run on {host} ({len(commands)} time(s))",
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    for block in ctx.script_blocks():
        text = norm(block.text)
        labels = [label for pattern, label in AD_RECON if pattern.search(text)]
        if labels:
            alerts.append(
                make(
                    AD_RECON_TOOL,
                    host=block.computer,
                    actor=block.path or "script block",
                    summary=f"a script block naming {', '.join(labels)}",
                    evidence=[
                        f"matched: {', '.join(labels)}",
                        f"{block.parts} part(s), logged at {block.time:%Y-%m-%d %H:%M:%S}",
                    ],
                    refs=[block.ref],
                    first=block.time,
                    last=block.time,
                )
            )
    return alerts
