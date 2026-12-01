"""Credential-access rules (A1201-A1207)."""

import unittest

from builders import analyze, event, fired, only

LSASS = r"C:\Windows\system32\lsass.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
#: Split so that the plain tool name never appears in this file.
WRAPPER = "Invoke-" + "Mimikatz"
GET_CHANGES = "%%7688\n\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}\n"
GET_ALL = "%%7688\n\t\t{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}\n"


def process(image, line, parent=r"C:\Windows\explorer.exe", user="LAB\\alice", offset=0, **extra):
    fields = {"Image": image, "CommandLine": line, "ParentImage": parent, "User": user, "IntegrityLevel": "Medium"}
    fields.update(extra)
    return event(1, "sysmon", offset=offset, **fields)


def command(program, line, offset=0, **extra):
    return event(
        4688,
        offset=offset,
        NewProcessName=program,
        CommandLine=line,
        SubjectUserName="alice",
        SubjectDomainName="LAB",
        TargetUserName="alice",
        ParentProcessName=r"C:\Windows\explorer.exe",
        **extra,
    )


def script(text, offset=0, number=1, total=1, block="{1111}", path=""):
    return event(
        4104,
        "powershell",
        offset=offset,
        ScriptBlockId=block,
        ScriptBlockText=text,
        MessageNumber=str(number),
        MessageTotal=str(total),
        Path=path,
    )


def access(source, granted="0x1010", offset=0):
    return event(
        10,
        "sysmon",
        offset=offset,
        SourceImage=source,
        TargetImage=LSASS,
        GrantedAccess=granted,
        SourceUser="LAB\\alice",
        CallTrace="C:\\Windows\\SYSTEM32\\ntdll.dll+4595c|C:\\Windows\\system32\\KERNELBASE.dll+8185|UNKNOWN(1a2b)",
    )


class Lsass(unittest.TestCase):
    def test_handle_requested_by_an_unknown_process(self):
        alert = only(
            [event(4656, ProcessName=r"C:\Tools\x.exe", ObjectName=LSASS, AccessMask="0x1010", SubjectUserName="alice")]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1201", "high"))
        self.assertIn("VM_READ", " ".join(alert.evidence))

    def test_the_windows_core_is_allowed(self):
        for name in (
            r"C:\Windows\system32\csrss.exe",
            r"C:\Windows\system32\lsass.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
        ):
            self.assertNotIn(
                "A1201", fired([event(4656, ProcessName=name, ObjectName=LSASS, AccessMask="0x1010")]), name
            )

    def test_handles_to_other_processes_do_not_count(self):
        self.assertEqual(
            fired(
                [
                    event(
                        4656,
                        ProcessName=r"C:\Tools\x.exe",
                        ObjectName=r"C:\Windows\system32\winlogon.exe",
                        AccessMask="0x1010",
                    )
                ]
            ),
            set(),
        )

    def test_sysmon_access_with_memory_read(self):
        alert = only([access(r"C:\Tools\unknown.exe")])
        self.assertEqual((alert.rule, alert.severity, alert.label), ("A1202", "high", "LSASS memory read"))

    def test_known_dumping_tools_are_critical(self):
        for tool in (r"C:\Tools\procdump64.exe", r"C:\Users\alice\Desktop\dumpert.exe", r"C:\Temp\nanodump.exe"):
            alert = only(
                [access(tool, granted="0x1fffff")],
            )
            self.assertEqual((alert.rule, alert.severity), ("A1202", "critical"), tool)

    def test_a_handle_without_read_rights_is_medium(self):
        self.assertEqual(only([access(r"C:\Tools\unknown.exe", granted="0x1000")]).severity, "medium")

    def test_the_windows_core_is_allowed_in_sysmon(self):
        for name in (
            r"C:\Windows\system32\csrss.exe",
            r"C:\Windows\system32\svchost.exe",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
        ):
            self.assertNotIn("A1202", fired([access(name)]), name)

    def test_access_to_other_processes_is_ignored(self):
        self.assertEqual(
            fired(
                [
                    event(
                        10,
                        "sysmon",
                        SourceImage=r"C:\Tools\x.exe",
                        TargetImage=r"C:\Windows\system32\notepad.exe",
                        GrantedAccess="0x1010",
                    )
                ]
            ),
            set(),
        )


class DumpingCommands(unittest.TestCase):
    def test_comsvcs_minidump(self):
        alert = only(
            [
                process(
                    r"C:\Windows\System32\rundll32.exe",
                    "rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump 4868 lsass.exe full",
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1203", "critical"))

    def test_procdump_and_mimikatz_syntax(self):
        self.assertIn("A1203", fired([command(r"C:\Tools\procdump.exe", "procdump64.exe -ma lsass.exe out.dmp")]))
        self.assertIn("A1203", fired([command(r"C:\Temp\x.exe", 'x.exe "sekurlsa::' + 'logonpasswords exit"')]))
        self.assertIn("A1203", fired([command(POWERSHELL, f"powershell -c {WRAPPER} -DumpCreds")]))

    def test_an_ordinary_command_is_not_a_dump(self):
        self.assertEqual(fired([command(r"C:\Windows\System32\whoami.exe", "whoami /all")]), {"A1601"})

    def test_saving_a_credential_hive(self):
        alert = only([command(r"C:\Windows\System32\reg.exe", r"reg save HKLM\SAM C:\temp\sam")])
        self.assertEqual((alert.rule, alert.severity), ("A1204", "high"))

    def test_shadow_copy_creation_is_reported_as_medium(self):
        alert = only([command(r"C:\Windows\System32\vssadmin.exe", "vssadmin create shadow /for=C:")])
        self.assertEqual((alert.rule, alert.severity), ("A1204", "medium"))

    def test_ntdsutil_and_esentutl(self):
        self.assertIn(
            "A1204",
            fired(
                [command(r"C:\Windows\System32\ntdsutil.exe", 'ntdsutil "ac i ntds" "ifm" "create full C:\\temp" q q')]
            ),
        )
        self.assertIn(
            "A1204",
            fired(
                [
                    command(
                        r"C:\Windows\System32\esentutl.exe",
                        r"esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\temp\ntds.dit",
                    )
                ]
            ),
        )


class ScriptBlocks(unittest.TestCase):
    def test_the_mimikatz_wrapper(self):
        alert = only([script(f"function {WRAPPER} {{ . {{ 'a' }} }}")])
        self.assertEqual((alert.rule, alert.severity), ("A1205", "high"))

    def test_windows_error_reporting_minidump_trick(self):
        alert = only(
            [script("$m = $WER.GetNestedType('NativeMethods', 'NonPublic').GetMethod('MiniDumpWriteDump', $Flags)")]
        )
        self.assertEqual(alert.rule, "A1205")
        self.assertIn("MiniDumpWriteDump", alert.evidence[0])

    def test_a_split_block_is_one_script(self):
        alerts = analyze(
            [
                script("$a = Get-Process lsass\n", number=1, total=2),
                script(
                    "$b = [Runtime.InteropServices.Marshal]::OpenProcess(1,0,$a.Id)\nReadProcessMemory($b)",
                    number=2,
                    total=2,
                ),
            ]
        )
        self.assertEqual([a.rule for a in alerts], ["A1205"])
        self.assertEqual(alerts[0].count, 1)

    def test_an_ordinary_script_is_quiet(self):
        self.assertEqual(
            fired([script("Get-ChildItem C:\\temp | Where-Object Length -gt 10 | Sort-Object Name")]), set()
        )


class StoresAndReplication(unittest.TestCase):
    def test_credential_store_access(self):
        for line in (
            "cmdkey /list",
            "vaultcmd /listcreds:'Windows Credentials' /all",
            "rundll32 keymgr.dll,KRShowKeyMgr",
        ):
            self.assertIn("A1206", fired([command(r"C:\Windows\System32\cmd.exe", line)]), line)

    def test_dcsync(self):
        events = [
            event(
                4662,
                offset=i,
                SubjectUserName="Administrator",
                SubjectDomainName="LAB",
                ObjectName="%{c6faf700}",
                Properties=props,
            )
            for i, props in enumerate([GET_CHANGES, GET_CHANGES, GET_ALL])
        ]
        alert = only(events)
        self.assertEqual((alert.rule, alert.severity), ("A1207", "critical"))

    def test_get_changes_alone_is_medium(self):
        self.assertEqual(
            only(
                [event(4662, SubjectUserName="Administrator", SubjectDomainName="LAB", Properties=GET_CHANGES)]
            ).severity,
            "medium",
        )

    def test_domain_controllers_replicate(self):
        self.assertEqual(
            fired([event(4662, SubjectUserName="DC02$", SubjectDomainName="LAB", Properties=GET_ALL)]), set()
        )
        self.assertEqual(
            fired([event(4662, SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY", Properties=GET_ALL)]), set()
        )


if __name__ == "__main__":
    unittest.main()
