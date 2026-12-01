"""Execution rules: encoded and downloaded PowerShell, LOLBins, and shells where they should not be."""

from __future__ import annotations

import base64
import binascii
import re

from avocet.analytics.base import Context, analyzer, make, rule, timed
from avocet.analytics.commands import (
    DOWNLOAD,
    HIDDEN,
    LOLBIN,
    PS_CRADLE,
    SCRIPT_SUSPICIOUS,
    SHELL_PIPE,
    basename,
    command_alerts,
    describe_commands,
    is_writable_path,
    matches,
    norm,
)
from avocet.util import listing

#: ``'+'`` joins between quoted fragments before a script block is called obfuscated. Legitimate scripts
#: use a handful; Emotet-style packing uses hundreds.
FRAGMENTS = 12

ENCODED_PS = rule(
    "A1301",
    "Encoded PowerShell command",
    "medium",
    "execution",
    "PowerShell started with -EncodedCommand or one of its short forms, directly or through another program.",
    "Avocet decodes the payload into the evidence. Read it: an administrative script is readable and boring; "
    "a download cradle or a credential command is not. The label says when hidden-window or policy-bypass "
    "flags came with it.",
    ("T1059.001",),
    "Deployment and inventory agents, build tools, management suites that pass complex arguments encoded.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
CRADLE = rule(
    "A1302",
    "Download cradle",
    "high",
    "execution",
    "A command or script block that downloads code from the internet and executes it in the same step.",
    "The evidence quotes the code. Establish what was fetched (the URL is in the evidence) and what it did next "
    "on the host; treat the host as compromised unless the URL belongs to a known deployment tool.",
    ("T1059.001", "T1105"),
    "Bootstrap scripts for well-known software (`irm https://get.rustup.rs | iex`), CI runners, some installers.",
    ("Security 4688", "Sysmon 1", "PowerShell 4104", "Task Scheduler 200"),
)
SCRIPT_SUSPECT = rule(
    "A1303",
    "Suspicious PowerShell script block",
    "high",
    "execution",
    "A script block that loads an assembly from memory, bypasses AMSI, decodes and executes base64, or runs an offensive framework.",
    "The evidence quotes the matched passage. These are building blocks of an attack, not of administration; "
    "check the host's other alerts for what the script did.",
    ("T1059.001", "T1562.001", "T1055"),
    "Security tooling and penetration-test frameworks used legitimately; a few software installers that load "
    "assemblies from memory.",
    ("PowerShell 4104",),
)
DOWNLOAD_TOOL = rule(
    "A1304",
    "Tool download through a system binary",
    "medium",
    "execution",
    "A system binary used to fetch a file from the internet: CertUtil, Bitsadmin, an FTP script, MSHTA from a URL, curl or wget.",
    "Find what was saved and whether it ran (A1306). CertUtil, Bitsadmin and FTP are rarely used by hand; "
    "curl and wget are reported as low because administrators use them constantly.",
    ("T1105", "T1218.003"),
    "curl and wget in scripts, PowerShell's Invoke-WebRequest with -OutFile in deployment tools, software "
    "updaters that shell out to Bitsadmin.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
LOLBIN_RUN = rule(
    "A1305",
    "System binary running script or remote payload",
    "high",
    "execution",
    "A signed Windows binary used the way living-off-the-land tooling uses it: script or remote content as the argument.",
    "Each label names the binary and what it was given. Legitimate use of these binaries almost never includes "
    "a URL, a script engine or a file in a writable directory; treat a hit as code execution.",
    ("T1218", "T1218.005", "T1218.010", "T1218.011"),
    "MSBuild and installers, application shims that call Rundll32 with system DLLs, Group Policy scripts. "
    "The signatures ask for script or remote content specifically to stay out of those.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
WRITABLE_RUN = rule(
    "A1306",
    "Execution from a writable path",
    "medium",
    "execution",
    "A program started from a directory ordinary users can write to: AppData, ProgramData, the public and temp folders, a user's Downloads.",
    "Look at the program's name, signature and hash, and at what started it. Execution as SYSTEM from such a "
    "directory is service hijacking until proven otherwise (the label says when that is the case).",
    ("T1059", "T1543.003", "T1566.001"),
    "Per-user application installs (browsers, editors, chat clients) and their updaters, installer staging "
    "folders under Temp, Electron applications. The rule excludes the common vendor folders under AppData.",
    ("Security 4688", "Sysmon 1"),
)
DOC_SHELL = rule(
    "A1307",
    "Shell spawned by a document reader or an accessibility tool",
    "high",
    "execution",
    "Word, Excel, Outlook, a PDF reader or an accessibility program (sethc, utilman, osk) started a shell, a script host or a discovery command.",
    "This is what a malicious macro, an exploited reader or an accessibility backdoor looks like. The command "
    "line is the evidence: collect the document or the binary, check the URL it contacted, and treat the host "
    "as compromised.",
    ("T1566.001", "T1204.002", "T1546.008"),
    "Add-ins and PDF printers that shell out to cmd, document-management plug-ins, OneNote's embedded-file "
    "previews. Accessibility tools start their own helpers in System32; only shells and discovery commands "
    "are reported.",
    ("Security 4688", "Sysmon 1"),
)
SYSTEM_SHELL = rule(
    "A1308",
    "System process spawned a shell",
    "medium",
    "execution",
    "A Windows core process (services.exe, winlogon.exe, lsass.exe, csrss.exe ...) started a shell or script host.",
    "Only services.exe starts programs on purpose, and it starts services, not shells. The label names the "
    "parent; lsass.exe or csrss.exe spawning anything at all is injection until proven otherwise.",
    ("T1055", "T1543.003", "T1047"),
    "The Task Scheduler (svchost.exe) and the WMI host starting task actions and WMI-created processes; they "
    "are reported as info. Installers that run from winlogon once.",
    ("Security 4688", "Sysmon 1"),
)
MASQUERADE = rule(
    "A1309",
    "Program running under another name",
    "medium",
    "execution",
    "A program was started under a file name different from the one it was built as (Sysmon's OriginalFileName does not match the image).",
    "Compare the two names. A system tool's name on a program built as something else is masquerading: take "
    "the hash, check the signature and the path, and look at what started it.",
    ("T1036.003",),
    "Installers and updaters that ship renamed helpers, copied or renamed system tools, some vendor agents.",
    ("Sysmon 1"),
)

_ENCODED = re.compile(r"powershell(?:_ise)?(?:\.exe)?\s+(?:[^\s]+\s+){0,6}-(enc|encodedcommand|ec|e)(?=\s|$)", re.I)
_BLOB = re.compile(r"\s-(?:enc|encodedcommand|ec|e)\s+([A-Za-z0-9+/=]{16,})", re.I)
_LOW_DOWNLOAD = {"curl or wget", "a PowerShell download"}
EXEC_EXT = frozenset(
    {"exe", "dll", "scr", "com", "cpl", "hta", "ps1", "vbs", "js", "jse", "wsf", "bat", "cmd", "jar", "msi"}
)
DOCUMENT_READERS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "mspub.exe",
        "onenote.exe",
        "onenoteim.exe",
        "msaccess.exe",
        "acrord32.exe",
        "acrord64.exe",
        "acrobat.exe",
        "foxitreader.exe",
        "foxitpdfreader.exe",
    }
)
#: Programs meant to be pressed at the logon screen; an attacker replaces or wraps them to get a shell there.
ACCESSIBILITY = frozenset(
    {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"}
)
SHELLS = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msbuild.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
    }
)
_PROBES = SHELLS | {"whoami.exe", "net.exe", "net1.exe", "hostname.exe"}
#: Parents that should never start a shell, with the severity each one gets. The Task Scheduler and the WMI
#: host legitimately start programs, so they are only reported for context.
SYSTEM_PROCESSES = {
    "lsass.exe": "critical",
    "smss.exe": "high",
    "csrss.exe": "high",
    "wininit.exe": "high",
    "spoolsv.exe": "high",
    "ftp.exe": "high",
    "services.exe": "medium",
    "winlogon.exe": "medium",
    "svchost.exe": "info",
    "wmiprvse.exe": "info",
    "dllhost.exe": "info",
}


def decoded(line: str) -> str:
    """The text behind an -EncodedCommand argument, or an empty string when it does not decode."""
    found = _BLOB.search(line)
    if not found:
        return ""
    blob = found.group(1)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
    except (binascii.Error, ValueError):
        return ""
    for encoding in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(encoding).replace("\x00", "").strip()
        except UnicodeDecodeError:
            continue
        if text and sum(character.isprintable() or character.isspace() for character in text) >= 0.9 * len(text):
            return norm(text)[:140]
    return ""


@analyzer
def encoded_powershell(ctx: Context) -> list:
    alerts = []
    for (host, _name, _), commands in command_alerts(ctx, [(_ENCODED, "encoded")]).items():
        hidden = any(HIDDEN.search(command.text) for command in commands)
        payload = next((text for text in (decoded(command.line) for command in commands) if text), "")
        alerts.append(
            make(
                ENCODED_PS,
                host=host,
                actor=commands[0].image,
                summary=f"PowerShell started with an encoded command ({len(commands)} time(s))",
                severity="high" if hidden else "",
                label="with hidden-window or policy-bypass flags" if hidden else "",
                evidence=[*describe_commands(commands), *([f"decoded: {payload}"] if payload else [])],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def download_cradle(ctx: Context) -> list:
    alerts = []
    found: dict[tuple[str, str], list] = {}
    for command in ctx.commands():
        if PS_CRADLE.search(command.text) or SHELL_PIPE.search(command.text):
            found.setdefault((command.event.host, command.name), []).append(command)
    for (host, name), commands in found.items():
        alerts.append(
            make(
                CRADLE,
                host=host,
                actor=commands[0].image,
                summary=f"{name} downloaded and executed code ({len(commands)} time(s))",
                evidence=describe_commands(commands),
                **timed([command.event for command in commands]),
            )
        )
    for block in ctx.script_blocks():
        found_cradle = PS_CRADLE.search(norm(block.text))
        if not found_cradle:
            continue
        start = max(0, found_cradle.start() - 40)
        alerts.append(
            make(
                CRADLE,
                host=block.computer,
                actor=block.path or "script block",
                summary="a script block that downloads and executes code",
                evidence=[
                    f"excerpt: {norm(block.text)[start : start + 180]}",
                    f"{block.parts} part(s), logged at {block.time:%Y-%m-%d %H:%M:%S}",
                ],
                refs=[block.ref],
                first=block.time,
                last=block.time,
            )
        )
    return alerts


@analyzer
def suspicious_script(ctx: Context) -> list:
    alerts = []
    for block in ctx.script_blocks():
        text = norm(block.text)
        labels = [label for label in matches(text, SCRIPT_SUSPICIOUS) if label]
        joins = text.count("'+'")
        if joins >= FRAGMENTS:
            labels.append(f"strings assembled from {joins} quoted fragments")
        if not labels:
            continue
        pattern = next((pattern for pattern, label in SCRIPT_SUSPICIOUS if label == labels[0]), None)
        found = pattern.search(text) if pattern else None
        start = max(0, found.start() - 40) if found else 0
        alerts.append(
            make(
                SCRIPT_SUSPECT,
                host=block.computer,
                actor=block.path or "script block",
                summary=f"a script block with {labels[0]} ({len(block.text):,} characters)",
                evidence=[
                    f"matched: {', '.join(dict.fromkeys(labels))}",
                    f"excerpt: {text[start : start + 180]}",
                    f"{block.parts} part(s), logged at {block.time:%Y-%m-%d %H:%M:%S}",
                ],
                refs=[block.ref],
                first=block.time,
                last=block.time,
            )
        )
    return alerts


@analyzer
def tool_downloads(ctx: Context) -> list:
    alerts = []
    for (host, _name, label), commands in command_alerts(ctx, DOWNLOAD).items():
        commands = [
            command for command in commands if not (PS_CRADLE.search(command.text) or SHELL_PIPE.search(command.text))
        ]
        if not commands:  # a command that also executes what it fetches is a cradle (A1302), not a download
            continue
        alerts.append(
            make(
                DOWNLOAD_TOOL,
                host=host,
                actor=commands[0].image,
                summary=f"{label} fetched a file from the internet ({len(commands)} time(s))",
                severity="low" if label in _LOW_DOWNLOAD else "",
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def lolbins(ctx: Context) -> list:
    alerts = []
    for (host, _name, label), commands in command_alerts(ctx, LOLBIN).items():
        alerts.append(
            make(
                LOLBIN_RUN,
                host=host,
                actor=commands[0].image,
                summary=f"{label} ({len(commands)} time(s))",
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def writable_execution(ctx: Context) -> list:
    alerts = []
    found: dict[tuple[str, str], list] = {}
    for command in ctx.commands():
        image = command.image.strip('"')
        if image and is_writable_path(image) and image.lower().rsplit(".", 1)[-1] in EXEC_EXT:
            found.setdefault((command.event.host, image.lower()), []).append(command)
    for (host, image), commands in found.items():
        elevated = any(
            command.integrity.lower() == "system"
            or command.user.lower().endswith("\\system")
            or command.user.lower() == "system"
            for command in commands
        )
        parents = sorted({command.parent_name for command in commands if command.parent_name})
        folder, _, leaf = image.rpartition("\\")
        alerts.append(
            make(
                WRITABLE_RUN,
                host=host,
                actor=image,
                summary=f"{leaf} ran from {folder} ({len(commands)} time(s))",
                severity="high" if elevated else "",
                label="running as SYSTEM" if elevated else "",
                evidence=[*describe_commands(commands, 3), f"started by: {listing(parents)}" if parents else ""],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def shells_from_unlikely_parents(ctx: Context) -> list:
    alerts = []
    found: dict[tuple[str, str, str, str], list] = {}
    for command in ctx.commands():
        parent = command.parent_name
        if not parent:
            continue
        if parent in DOCUMENT_READERS and command.name in SHELLS:
            found.setdefault((command.event.host, parent, command.name, "document"), []).append(command)
        elif parent in ACCESSIBILITY and command.name in _PROBES:
            found.setdefault((command.event.host, parent, command.name, "accessibility"), []).append(command)
        elif parent in SYSTEM_PROCESSES and command.name in SHELLS:
            found.setdefault((command.event.host, parent, command.name, "system"), []).append(command)
    for (host, parent, name, kind), commands in found.items():
        severity = ""
        if kind == "document" or kind == "accessibility":
            rule_id = DOC_SHELL
        else:
            rule_id, severity = SYSTEM_SHELL, SYSTEM_PROCESSES[parent]
        alerts.append(
            make(
                rule_id,
                host=host,
                actor=commands[0].image,
                summary=f"{parent} started {name} ({len(commands)} time(s))",
                label=f"{parent} started {name}",
                severity=severity,
                evidence=describe_commands(commands),
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def masquerading(ctx: Context) -> list:
    alerts = []
    renamed = []
    for command in ctx.commands():
        original = command.event.get("OriginalFileName")
        name = basename(command.image)
        if original and name and original not in {"?", "-"} and "?" not in original and original.lower() != name:
            renamed.append((command, original))
    grouped: dict[tuple[str, str, str], list] = {}
    for command, original in renamed:
        grouped.setdefault((command.event.host, command.image.lower(), original.lower()), []).append(command)
    for (host, image, original), commands in grouped.items():
        alerts.append(
            make(
                MASQUERADE,
                host=host,
                actor=image,
                target=original,
                summary=f"{basename(image)} was built as {original} ({len(commands)} time(s))",
                label=f"running as {basename(image)}, built as {original}",
                evidence=describe_commands(commands, 3),
                **timed([command.event for command in commands]),
            )
        )
    return alerts
