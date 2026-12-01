"""Process creations from every source, and the signatures the execution rules share.

A command line reaches the logs through Security 4688, Sysmon 1, a Task Scheduler action or a
WMI consumer. :func:`collect_commands` puts them on one footing so a rule is written once and
reads them all. Signature patterns are written as adjacent literals where an antivirus would
otherwise flag this file for containing them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from avocet.analytics.base import Context
from avocet.model import Event

_WS = re.compile(r"\s+")


def norm(text: str) -> str:
    """Lower-case, single-spaced, quote-free text: the form every signature is matched against."""
    return _WS.sub(" ", (text or "").replace("\x00", "").replace('"', "").lower()).strip()


def program_of(line: str) -> str:
    """The program a command line starts with, quoted or not."""
    line = (line or "").strip()
    if line.startswith('"'):
        return line[1 : line.find('"', 1)] if '"' in line[1:] else line[1:]
    return line.split(" ")[0] if line else ""


@dataclass(slots=True)
class Command:
    """One thing that was started, as the log recorded it."""

    event: Event
    image: str  # program that ran (the path, or what the log put in its place)
    line: str  # command line, when logged
    parent: str = ""  # program that started it, when logged
    user: str = ""
    integrity: str = ""
    hashes: dict[str, str] = field(default_factory=dict)  # algorithm -> digest, as Sysmon logged them
    kind: str = "process"  # process | task | wmi

    @property
    def name(self) -> str:
        return basename(self.image)

    @property
    def parent_name(self) -> str:
        return basename(self.parent)

    @property
    def text(self) -> str:
        return norm(f"{self.image} {self.line}")


def basename(path: str) -> str:
    """File name part of a path or command line, lower-cased."""
    path = (path or "").strip().strip('"').lower()
    for sep in ("\\", "/"):
        if sep in path:
            path = path.rsplit(sep, 1)[1]
    return path.split()[0] if path.split() else path


def parse_hashes(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in text.split(","):
        algorithm, _, digest = item.strip().partition("=")
        if digest:
            out[algorithm.strip().upper()] = digest.strip().lower()
    return out


def collect_commands(ctx: Context) -> list[Command]:
    """Every process creation the loaded logs recorded, in time order."""
    found: list[Command] = []
    for event in ctx.select("security", 4688):
        found.append(
            Command(
                event,
                event.get("NewProcessName"),
                event.get("CommandLine"),
                event.get("ParentProcessName"),
                event.target_user or event.subject_user,
                event.get("MandatoryLabel"),
            )
        )
    for event in ctx.select("sysmon", 1):
        found.append(
            Command(
                event,
                event.get("Image"),
                event.get("CommandLine"),
                event.get("ParentImage"),
                event.get("User"),
                event.get("IntegrityLevel"),
                parse_hashes(event.get("Hashes")),
            )
        )
    for event in ctx.select("taskscheduler", 200, 129):
        line = event.get("Command", "Image", "ActionName")
        found.append(Command(event, program_of(line), line, "", event.get("User"), kind="task"))
    for event in ctx.select("sysmon", 20):
        if "command" in event.get("Type").lower():
            line = event.get("Destination").strip().strip('"').strip()
            found.append(Command(event, program_of(line), line, "", event.get("User"), kind="wmi"))
    found.sort(key=lambda command: command.event.time)
    return found


@dataclass(slots=True)
class ScriptBlock:
    """A PowerShell script block put back together from its parts (4104)."""

    event: Event  # the first part
    computer: str
    text: str
    parts: int

    @property
    def time(self):
        return self.event.time

    @property
    def ref(self) -> str:
        return self.event.ref

    @property
    def path(self) -> str:
        return self.event.get("Path")


def collect_script_blocks(ctx: Context) -> list[ScriptBlock]:
    """Script blocks in time order; a block the log split across events is one entry."""
    parts: dict[tuple[str, str], list[Event]] = {}
    for event in ctx.select("powershell", 4104):
        key = (event.computer, event.get("ScriptBlockId") or f"{event.source}:{event.index}")
        parts.setdefault(key, []).append(event)
    blocks: list[ScriptBlock] = []
    for items in parts.values():
        items.sort(key=lambda event: int(event.get("MessageNumber", default="1").strip() or 1))
        text = "".join(event.get("ScriptBlockText", default="") for event in items)
        blocks.append(ScriptBlock(items[0], items[0].computer, text, len(items)))
    blocks.sort(key=lambda block: block.time)
    return blocks


def table(*pairs: tuple[str, str]) -> list[tuple[re.Pattern, str]]:
    """Compile ``(pattern, label)`` pairs. A label may contain ``{}`` for the first capture group."""
    return [(re.compile(pattern, re.I | re.S), label) for pattern, label in pairs]


def matches(text: str, signatures: list[tuple[re.Pattern, str]]) -> list[str]:
    """Labels of every signature that matches ``text``, in signature order."""
    return [label for pattern, label in signatures if pattern.search(text)]


def first_match(text: str, signatures: list[tuple[re.Pattern, str]]) -> str:
    """Label of the first signature that matches, with ``{}`` filled from its first capture group."""
    for pattern, label in signatures:
        found = pattern.search(text)
        if found:
            name = (found.group(1) or "").strip('\\" ') if found.groups() else ""
            return label.format(name)
    return ""


def command_alerts(ctx: Context, signatures: list[tuple[re.Pattern, str]]) -> dict[tuple[str, str, str], list[Command]]:
    """Commands matching a signature, grouped by host, program and the first label that matched."""
    found: dict[tuple[str, str, str], list[Command]] = {}
    for command in ctx.commands():
        label = next((label for pattern, label in signatures if pattern.search(command.text)), None)
        if label:
            found.setdefault((command.event.host, command.name, label), []).append(command)
    return found


def describe_commands(commands: list[Command], limit: int = 6) -> list[str]:
    """Evidence lines for the first few commands of a group: when, what, started by whom."""
    lines = []
    for command in commands[:limit]:
        line = norm(command.line)[:160]
        who = f" as {command.user}" if command.user else ""
        parent = f", started by {basename(command.parent)}" if command.parent else ""
        lines.append(f"{command.event.time:%Y-%m-%d %H:%M:%S}  {line or command.image}{parent}{who}  [{command.kind}]")
    if len(commands) > limit:
        lines.append(f"... {len(commands) - limit} more")
    return lines


# --- signatures -----------------------------------------------------------------------------------

LSASS_DUMP = table(
    (r"\bprocdump(64)?(\.exe)?\b.{0,80}\blsass", "procdump against LSASS"),
    (r"comsvcs\.dll\s*,\s*minidump", "comsvcs.dll MiniDump"),
    (r"\bnanodump\b", "NanoDump"),
    (r"\bdumpert(\.exe|\.dll)?\b", "Dumpert"),
    (r"minidumpwritedump", "MiniDumpWriteDump"),
    (r"\blsass[^\s]*\.dmp\b", "a dump file named after LSASS"),
    (r"(sekurlsa|kerberos|lsadump|dpapi|crypto|privilege|vault|credman)::", "Mimikatz module syntax"),
    (r"\bmimi" r"katz", "Mimikatz"),
    (r"\bpypy" r"katz\b", "pypykatz"),
    (r"\bsecrets" r"dump\b", "Impacket secretsdump"),
    (r"\b(pwdump|fgdump|gsecdump|cachedump)\b", "a hash-dumping tool"),
    (r"\b(la|wi)zagne\b", "Lazagne"),
)

STORE_DUMP = table(
    (r"\breg(\.exe)?\s+(save|export)\s+\"?hklm\\(sam|security|system)\b", "a credential hive saved with reg"),
    (r"\bntdsutil\b", "ntdsutil"),
    (r"\besentutl(\.exe)?\s+/y\b", "esentutl copy"),
    (r"\bdiskshadow(\.exe)?\b", "diskshadow"),
    (r"ntds\.dit", "the NTDS database named on the command line"),
    (r"\bvssadmin(\.exe)?\s+create\s+shadow\b", "shadow copy created"),
    (r"\bwmic(\.exe)?\s+(\S+\s+)?shadowcopy\s+call\s+create\b", "shadow copy created"),
)

CRED_STORE = table(
    (r"\bvaultcmd(\.exe)?\s+/list", "VaultCmd"),
    (r"\bcmdkey(\.exe)?\s+/list", "CmdKey"),
    (r"keymgr\.dll\s*,\s*krshowkeymgr", "the saved-credentials dialog"),
    (r"\bpasswordvault\b", "PasswordVault"),
    (r"\b(webbrowserpassview|mailpassview|pspv|browsinghistoryview|nirsoft)\b", "NirSoft credential tools"),
    (r"\bkee" r"thief\b|\bget-kee" r"passdatabasekey\b", "KeePass theft"),
    (r"\\(google\\chrome|microsoft\\edge|bravesoftware)\\.{0,80}\\login data\b", "a browser credential database"),
)

SCRIPT_CREDENTIAL = table(
    (r"invoke-" r"mimi" r"katz|dump" r"creds|sharp" r"dump|out-" r"minidump", "a credential-dumping cmdlet"),
    (r"(sekurlsa|kerberos|lsadump|dpapi|crypto|privilege|vault|credman)::", "Mimikatz module syntax"),
    (
        r"minidumpwritedump|dbghelp\.dll|windowserrorreporting'\).{0,160}nativemethods",
        "LSASS dumped through MiniDumpWriteDump",
    ),
    (
        r"(readprocessmemory|openprocess).{0,400}lsass|lsass.{0,400}(readprocessmemory|openprocess)",
        "LSASS read through the Windows API",
    ),
    (
        r"get-(vaultcredential|vaultsecret|passhashes|gpppassword|gppautologon|keystrokes)|\blaps" r"toolkit\b",
        "a credential-harvesting cmdlet",
    ),
    (r"(get|read)-kee" r"pass|\bkee" r"thief\b", "KeePass theft"),
    (
        r"\b(login data|logins\.json|cookies|local state)\b.{0,80}(copy-item|get-content|sqlite|streamreader)",
        "a browser credential database",
    ),
)

PS_FETCH = r"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|net\.webclient|\bwebclient\b)"
PS_EXEC = r"(invoke-expression|\biex\b|start-process|invoke-item)"
PS_CRADLE = re.compile(rf"{PS_FETCH}.{{0,300}}?{PS_EXEC}|{PS_EXEC}.{{0,300}}?{PS_FETCH}", re.I | re.S)
SHELL_PIPE = re.compile(
    r"\b(curl|wget)(\.exe)?\s.{0,300}\|\s*(iex|invoke-expression|powershell|pwsh|bash|sh|cmd|wscript)(\.exe)?\b",
    re.I | re.S,
)

ENCODED = re.compile(r"\s-(enc|encodedcommand|ec|e)(?=\s|$)", re.I)
HIDDEN = re.compile(
    r"\s-(w|windowstyle)\s+(hidden|minimized)\b|\s-noni\b|\s-noprofile\b|\s-ep\s+bypass\b|\s-exec(utionpolicy)?\s+bypass\b",
    re.I,
)
POWERSHELL = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe"})

SCRIPT_SUSPICIOUS = table(
    (
        r"\[(system\.)?reflection\.assembly\]::load|\[reflection\.assembly\]::loadfrom|\[system\.assembly\]::load",
        "an assembly loaded from memory or the network",
    ),
    (r"amsiutils|amsi\.dll|amsinit\.dll|amsi.{0,40}(bypass|patch)", "an AMSI bypass"),
    (
        r"invoke-reflectivepeinjection|invoke-dllinjection|invoke-shellcode|invoke-tokenmanipulation|invoke-"
        r"obfuscation|out-encoded"
        r"command|invoke-duckhunt",
        "an offensive PowerShell framework",
    ),
    (
        r"frombase64string.{0,200}(invoke-expression|\biex\b)|(invoke-expression|\biex\b).{0,200}frombase64string",
        "base64 decoded and executed",
    ),
    (r"invoke-wmimethod|invoke-cimmethod.{0,80}win32_process.{0,60}create", "a process created over WMI"),
    (r"\[char\]\s*(\(?\$|\(?0x|\d)|\)\s*-join\s*''", "strings built character by character"),
)

DOWNLOAD = table(
    (r"\bcertutil(\.exe)?\b.{0,80}(-urlcache|-split|\s-f\s)", "CertUtil"),
    (r"\bbitsadmin(\.exe)?\b.{0,80}(/transfer|/addfile|/setcustomheaders|/create .{0,40}http)", "Bitsadmin"),
    (r"\bftp(\.exe)?\s+-s:", "an FTP script"),
    (r"\bdesktopimgdownldr(\.exe)?\b.{0,80}/lockscreen:", "DesktopImgDownldr"),
    (r"\b(curl|wget)(\.exe)?\s.{0,200}(https?|ftp)://", "curl or wget"),
    (
        r"\b(invoke-webrequest|\biwr\b|start-bitstransfer|downloadfile|downloadstring).{0,160}(-outfile|-destination|http)",
        "a PowerShell download",
    ),
)

LOLBIN = table(
    (
        r"\bmshta(\.exe)?\b.{0,200}(javascript:|vbscript:|https?:|ftp:|\\\\|file:)",
        "MSHTA running script or remote content",
    ),
    (
        r"\brundll32(\.exe)?\b.{0,200}(javascript:|vbscript:|https?:|ftp:|\.sct\b|\.hta\b|\.js\b|\.vbs\b|advpack\.dll|ieadvpack\.dll|setupapi\.dll|syssetup\.dll|pcwutl\.dll|mshtml\.dll|shdocvw\.dll|zipfldr\.dll|url\.dll,\s*openurl|dfshim\.dll)",
        "Rundll32 running script or remote content",
    ),
    (r"\bregsvr32(\.exe)?\b.{0,120}(/i:|https?:|\.sct\b)", "Regsvr32 with a remote script"),
    (r"\b[wc]script(\.exe)?\s+\S*\s*//e:(jscript|vbscript)", "a script host with a forced engine"),
    (r"\bodbcconf(\.exe)?\b.{0,60}(/a|/f)", "ODBCConf loading a library"),
    (r"\bmsbuild(\.exe)?\b.{0,120}https?:", "MSBuild with a remote project"),
    (r"\binstallutil(\.exe)?\b", "InstallUtil"),
    (r"\bregsvcs(\.exe)?\b", "RegSvcs"),
    (r"\bregasm(\.exe)?\b", "RegAsm"),
    (r"\bwmic(\.exe)?\s+(\S+\s+)?process\s+call\s+create\b", "a process created over WMI"),
    (r"\bmsxsl(\.exe)?\b.{0,120}\.xsl", "MSXSL running a stylesheet"),
    (r"\bpcalua(\.exe)?\b.{0,80}-a\b", "PCALUA"),
    (r"\bcmstp(\.exe)?\b.{0,80}/s\b", "CMSTP"),
    (r"\bforfiles(\.exe)?\b.{0,80}/c\s+cmd", "ForFiles spawning a shell"),
    (r"\bxwizard(\.exe)?\b", "XWizard"),
    (r"\bmavinject(\.exe)?\b", "MavInject"),
    (r"\bmsiexec(\.exe)?\b.{0,120}(https?|ftp)://", "MSI from a remote location"),
)

DISCOVERY_ACCOUNT = table(
    (r"\bnet(\.exe)?\s+(user|users|group|groups|localgroup|localgroups|accounts)\b", "net"),
    (r"\bwhoami(\.exe)?\s+/(all|groups|priv)", "whoami"),
    (r"\bds(query|get)\b", "dsquery"),
    (
        r"\bget-(aduser|adgroup|adgroupmember|adcomputer|localuser|localgroup|localgroupmember)\b",
        "PowerShell account cmdlets",
    ),
    (
        r"\b(netdom|nltest)(\.exe)?\s+(\S+\s+){0,4}(query|dclist|domain_trusts|dc_list|/dclist|/domain_trusts)",
        "domain enumeration",
    ),
)

DISCOVERY_SYSTEM = table(
    (r"\bipconfig(\.exe)?\s+/all\b", "ipconfig"),
    (r"\bsysteminfo(\.exe)?\b", "systeminfo"),
    (r"\bnet(\.exe)?\s+(view|share|session|use|start|file)\b", "net"),
    (r"\b(netstat|arp|route|nbtstat)(\.exe)?\s+[-/]", "network utilities"),
    (r"\bnltest(\.exe)?\b", "nltest"),
    (r"\btasklist(\.exe)?\b", "tasklist"),
    (r"\bquery\s+(user|session|process)\b|\bqwinsta\b|\bquser\b", "session enumeration"),
    (
        r"\bwmic(\.exe)?\s+(\S+\s+){0,3}(ntdomain|computersystem|group|useraccount|share|logicaldisk|quickfixengineering)\b",
        "WMI system queries",
    ),
    (r"\b(get-wmiobject|get-ciminstance|gwmi)(\s+-\S+)*\s+(win32_|root\\)", "WMI system queries"),
    (r"\btest-netconnection\b|\btnc\b.{0,40}-port", "Test-NetConnection"),
    (r"\bnetsh(\.exe)?\s+(advfirewall|firewall)\s+(show|dump)\b", "the firewall configuration read"),
)

AD_RECON = table(
    (r"\bsharp" r"hound\b|\bblood" r"hound\b|invoke-" r"blood" r"hound|get-" r"blood" r"hounddata", "BloodHound"),
    (
        r"\b(find-localadminaccess|invoke-sharefinder|invoke-userhunter|get-netcomputer|get-netuser|get-domaincontroller|get-forestdomain|get-domainuser|get-domaincomputer|invoke-domainsharefinder)\b|power"
        r"view\.ps1",
        "PowerView",
    ),
    (r"\b(get|set|add|remove|find)-objectacl\b", "ACL editing with PowerView"),
    (r"\b(adfind|ldapsearch|sharp" r"view|seat" r"belt|win" r"peas)\b", "a domain reconnaissance tool"),
    (r"\brubeus\b|\bke" r"keo\b", "Kerberos attack tooling"),
)

#: Service names of the protection agents the tampering rules watch for.
SECURITY_SERVICES = (
    "windefend",
    "sense",
    "mssense",
    "wdnisvsvc",
    "wscsvc",
    "securityhealthservice",
    "sysmon64",
    "sysmon",
)

DEFENSE_CMD = table(
    (
        r"\b(sc|net)(\.exe)?\s+(stop|config|delete)\s+\"?(" + "|".join(SECURITY_SERVICES) + r")\b",
        "a security service stopped, reconfigured or deleted",
    ),
    (
        r"\b(stop-service|set-service|suspend-service|remove-service|restart-service)\b.{0,80}("
        + "|".join(SECURITY_SERVICES)
        + r")\b",
        "a security service altered in PowerShell",
    ),
    (r"\btaskkill(\.exe)?\b.{0,60}/im\s+\"?(msmpeng|nissrv|sense|sysmon64|sysmon)\b", "a security process killed"),
    (r"\b(set|add|remove)-mppreference\b", "Defender preferences changed from a command line"),
    (
        r"\breg(\.exe)?\s+(add|delete)\b.{0,200}(scriptblocklogging|modulelogging|transcription|amsienable|disableantispyware|disableantivirus|disablerealtimemonitoring)",
        "a logging or protection setting written with reg",
    ),
    (
        r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b.{0,40}-logname|remove-item.{0,120}winevt\\\\logs",
        "event logs cleared or deleted by command",
    ),
    (
        r"set-itemproperty.{0,200}(scriptblocklogging|enablescriptblocklogging|amsienable)",
        "PowerShell logging or AMSI switched off in PowerShell",
    ),
)

RECOVERY_INHIBIT = table(
    (
        r"\bvssadmin(\.exe)?\s+(delete|resize)\s+(shadows|shadowstorage)\b",
        "shadow copies deleted or their storage shrunk",
    ),
    (
        r"\bwmic(\.exe)?\s+(\S+\s+){0,3}shadowcopy\s+(call\s+)?(delete|unlink|remove)\b",
        "shadow copies deleted over WMI",
    ),
    (r"\bwbadmin(\.exe)?\s+delete\b", "the backup catalog deleted"),
    (
        r"\bbcdedit(\.exe)?\s+/set\b.{0,60}(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
        "recovery options switched off with bcdedit",
    ),
    (r"\bdisable-computerrestore\b", "System Restore disabled"),
)

FIREWALL = table(
    (
        r"\bnetsh(\.exe)?\s+ad(?:vfirewall)?\s+s(?:et)?\s+a(?:llprofiles)?\s+s(?:tate)?\s+o(?:ff)?(?=\s|$)",
        "Windows Firewall switched off",
    ),
    (r"\bnetsh(\.exe)?\s+firewall\s+set\s+opmode\s+disable", "Windows Firewall switched off"),
    (
        r"\bset-netfirewallprofile\b.{0,120}-enabled\s+(false|0)|\bdisable-netfirewallrule\b",
        "a firewall profile or rule disabled in PowerShell",
    ),
    (
        r"\bnetsh(\.exe)?\s+i(?:nterface)?\s+p(?:ortproxy)?\s+(?:a(?:dd)?|s(?:et)?)\s+v(?:[46]tov[46])?(?=\s|$)",
        "a port proxy added",
    ),
    (r"\bnew-netfirewallrule\b.{0,160}-direction", "a firewall rule added"),
)

# --- paths ----------------------------------------------------------------------------------------

#: Directories every user (or every service running as a user) can write to.
WRITABLE_DIRS = (
    "\\appdata\\roaming\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\locallow\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\windows\\temp\\",
    "\\perflogs\\",
    "\\windows\\fonts\\",
    "\\windows\\addins\\",
    "\\windows\\tasks\\",
    "\\windows\\help\\",
    "\\windows\\tracing\\",
    "\\windows\\debug\\",
)
_WRITABLE_HOME = re.compile(r"\\users\\[^\\]+\\(downloads|desktop|documents|music|videos|pictures)\\", re.I)
#: Vendor folders under AppData where well-known software legitimately installs itself.
VENDOR_DIRS = (
    "\\programs\\",
    "\\packages\\",
    "\\windowsapps\\",
    "\\microsoft\\",
    "\\google\\",
    "\\mozilla\\",
    "\\adobe\\",
    "\\oracle\\",
    "\\python\\",
    "\\nodejs\\",
    "\\jetbrains\\",
    "\\discord\\",
    "\\slack\\",
    "\\electron\\",
    "\\docker\\",
    "\\virtualbox\\",
    "\\steam\\",
    "\\epic games\\",
    "\\dropbox\\",
    "\\onedrive\\",
    "\\icloud\\",
    "\\zoom\\",
    "\\telegram\\",
    "\\postman\\",
    "\\bravesoftware\\",
    "\\opera software\\",
    "\\vivaldi\\",
    "\\openjdk\\",
    "\\common files\\",
    "\\github desktop\\",
    "\\cursor\\",
    "\\vscode\\",
    "\\code\\",
)


def is_writable_path(path: str) -> bool:
    """True for a program path in a directory that ordinary users can write to."""
    path = (path or "").lower().replace("/", "\\")
    if any(folder in path for folder in WRITABLE_DIRS):
        return True
    if "\\appdata\\local\\" in path:
        return not any(vendor in path for vendor in VENDOR_DIRS)
    return bool(_WRITABLE_HOME.search(path))


SCRIPT_EXT = frozenset({".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".sct", ".xlst", ".cpl"})
INTERPRETERS = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msbuild.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
        "wmic.exe",
        "schtasks.exe",
    }
)
