"""Persistence and account rules (A1401-A1413)."""

import unittest

from builders import HOST, analyze, event, fired, only, pick

SCM = "Service Control Manager"
TASK = (
    '<?xml version="1.0" encoding="UTF-16"?>\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
    '<Triggers/><Actions Context="Author">{exec}</Actions></Task>'
)
EXEC = "<Exec><Command>{}</Command><Arguments>{}</Arguments></Exec>"


def service(name, path, offset=0, start="auto start", host=HOST, eid=7045, **extra):
    return event(
        eid,
        "system",
        offset=offset,
        host=host,
        ServiceName=name,
        ImagePath=path,
        ServiceType="user mode service",
        StartType=start,
        AccountName="LocalSystem",
        **extra,
    )


def key(
    target, details="Binary Data", eid=13, offset=0, image=r"C:\Windows\system32\reg.exe", user="LAB\\alice", **extra
):
    return event(
        eid,
        "sysmon",
        offset=offset,
        EventType="SetValue",
        TargetObject=target,
        Details=details,
        Image=image,
        User=user,
        **extra,
    )


def account(eid, offset=0, target="svc_account", by="alice", host=HOST, **extra):
    return event(
        eid,
        offset=offset,
        host=host,
        TargetUserName=target,
        TargetDomainName="LAB",
        TargetSid="S-1-5-21-1-2-3-1105",
        SubjectUserName=by,
        SubjectDomainName="LAB",
        SubjectLogonId="0x3e7",
        **extra,
    )


class Services(unittest.TestCase):
    def test_service_installed_is_info(self):
        alert = only([service("LegitSvc", r"C:\Program Files\Vendor\svc.exe")])
        self.assertEqual((alert.rule, alert.severity), ("A1401", "info"))

    def test_service_from_a_writable_directory(self):
        alert = pick([service("Backdoor", r"C:\ProgramData\update\svc.exe")], "A1402")
        self.assertEqual(alert.severity, "high")

    def test_service_starting_a_script_interpreter(self):
        self.assertEqual(pick([service("Stage", "cmd.exe /c C:\\temp\\a.exe")], "A1402").severity, "high")

    def test_service_on_a_network_share(self):
        self.assertEqual(pick([service("Remote", r"\\admin\c$\tools\a.exe")], "A1402").severity, "high")

    def test_psexec_is_named(self):
        alerts = analyze([service("PSEXESVC", r"C:\Windows\PSEXESVC.exe")])
        self.assertEqual(sorted(a.rule for a in alerts), ["A1401", "A1402"])
        self.assertTrue(any("PsExec" in line for a in alerts for line in a.evidence))

    def test_another_providers_7045_is_not_a_service_event(self):
        other = event(7045, "system", ServiceName="x", ImagePath="cmd.exe")
        other.provider = "Microsoft-Windows-FilterManager"
        self.assertEqual(fired([other]), set())


class Tasks(unittest.TestCase):
    def test_task_registered_is_info(self):
        task = event(
            4698,
            SubjectUserName="SYSTEM",
            SubjectDomainName="NT AUTHORITY",
            TaskName="\\Microsoft\\Windows\\x",
            TaskContent=TASK.format(exec=EXEC.format("x.exe", "")),
        )
        alert = only([task])
        self.assertEqual((alert.rule, alert.severity), ("A1403", "info"))

    def test_task_with_a_script_interpreter_is_medium(self):
        task = event(
            4698,
            SubjectUserName="alice",
            SubjectDomainName="LAB",
            TaskName="\\Custom",
            TaskContent=TASK.format(exec=EXEC.format("cmd.exe", "/c whoami &gt; C:\\temp\\x.txt")),
        )
        alerts = analyze([task])
        self.assertEqual(sorted(a.rule for a in alerts), ["A1403", "A1404"])
        suspicious = next(a for a in alerts if a.rule == "A1404")
        self.assertEqual(suspicious.severity, "medium")
        self.assertIn("cmd.exe /c whoami > c:\\temp\\x.txt", " ".join(suspicious.evidence))

    def test_task_with_an_encoded_command_is_high(self):
        task = event(
            4698,
            SubjectUserName="alice",
            SubjectDomainName="LAB",
            TaskName="\\Custom",
            TaskContent=TASK.format(exec=EXEC.format("powershell.exe", "-enc QQBVAHIA")),
        )
        alerts = [a for a in analyze([task]) if a.rule == "A1404"]
        self.assertEqual(alerts[0].severity, "high")

    def test_task_action_started(self):
        action = event(
            200,
            "taskscheduler",
            TaskName="\\Custom",
            User="LAB\\alice",
            Command="mshta https://x.example/a.hta",
            ActionName="mshta.exe",
        )
        self.assertEqual(pick([action], "A1404").severity, "high")


class Registry(unittest.TestCase):
    def test_autostart_value(self):
        alert = only(
            [
                key(
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater",
                    '"C:\\Program Files\\Vendor\\u.exe" -s',
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1405", "low"))

    def test_autostart_value_in_a_writable_directory(self):
        alert = only(
            [
                key(
                    r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\Tendyron",
                    r"C:\Users\Public\tools\a.exe",
                )
            ]
        )
        self.assertEqual(alert.severity, "medium")

    def test_file_in_the_startup_folder(self):
        alert = only(
            [
                event(
                    11,
                    "sysmon",
                    TargetFilename=r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk",
                    Image=r"C:\Windows\explorer.exe",
                )
            ]
        )
        self.assertEqual(alert.rule, "A1405")

    def test_ifeo_debugger_on_an_accessibility_binary(self):
        alert = only(
            [
                key(
                    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger",
                    r'"C:\Windows\System32\cmd.exe"',
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1406", "high"))
        self.assertEqual(alert.label, "an accessibility-feature backdoor")

    def test_winlogon_shell_and_silent_process_exit(self):
        self.assertEqual(
            only(
                [
                    key(
                        r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
                        '"C:\\Users\\alice\\AppData\\Roaming\\x\\a.exe",explorer.exe',
                    )
                ]
            ).rule,
            "A1406",
        )
        self.assertEqual(
            only(
                [
                    key(
                        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe\MonitorProcess",
                        r"C:\windows\temp\evil.exe",
                    )
                ]
            ).rule,
            "A1406",
        )

    def test_a_com_class_server_is_medium(self):
        self.assertEqual(
            only(
                [
                    key(
                        r"HKLM\SOFTWARE\Classes\CLSID\{12345678-1234-1234-1234-123456789abc}\InprocServer32",
                        r"C:\temp\x.dll",
                    )
                ]
            ).severity,
            "medium",
        )

    def test_other_registry_writes_are_quiet(self):
        self.assertEqual(fired([key(r"HKLM\SOFTWARE\Vendor\App\Setting", "DWORD (0x00000001)")]), set())

    def test_sam_written_by_another_process(self):
        alert = only([key(r"HKLM\SAM\SAM\Domains\Account\Users\Names\backdoor", eid=12, image=r"C:\Tools\reg.exe")])
        self.assertEqual((alert.rule, alert.severity), ("A1413", "high"))

    def test_sam_written_by_lsass_is_low(self):
        alert = only(
            [key(r"HKLM\SAM\SAM\Domains\Account\Users\Names\newuser", eid=12, image=r"C:\Windows\system32\lsass.exe")]
        )
        self.assertEqual(alert.severity, "low")


class Wmi(unittest.TestCase):
    def test_subscription(self):
        events = [
            event(
                19,
                "sysmon",
                offset=0,
                Operation="Created",
                User="LAB\\alice",
                EventNamespace="root\\cimv2",
                Name=' "F1"',
                Query=' "SELECT * FROM __InstanceModificationEvent"',
            ),
            event(
                20,
                "sysmon",
                offset=1,
                Operation="Created",
                User="LAB\\alice",
                Name=' "C1"',
                Type="Command Line",
                Destination=' "c:\\Windows\\System32\\cmd.exe"',
            ),
            event(
                21,
                "sysmon",
                offset=2,
                Operation="Created",
                User="LAB\\alice",
                Consumer=' "CommandLineEventConsumer.Name=\\"C1\\""',
                Filter=' "__EventFilter.Name=\\"F1\\""',
            ),
        ]
        alerts = analyze(events)
        self.assertEqual([a.rule for a in alerts], ["A1407"])
        self.assertTrue(any("cmd.exe" in line for line in alerts[0].evidence))


class Accounts(unittest.TestCase):
    def test_account_created(self):
        alert = only([account(4720, target="svc_account", by="admin", NewUacValue="0x15")])
        self.assertEqual((alert.rule, alert.severity), ("A1408", "low"))

    def test_computer_account_lookalike(self):
        alert = only([account(4720, target="$", by="WIN16-IR$")])
        self.assertEqual((alert.severity, alert.label), ("high", "computer-account lookalike"))

    def test_new_account_then_added_to_administrators(self):
        events = [
            account(4720, offset=0),
            event(
                4732,
                offset=10,
                MemberName="LAB\\svc_account",
                MemberSid="S-1-5-21-1-2-3-1105",
                TargetUserName="Administrators",
                by="admin",
            ),
        ]
        alerts = {a.rule: a for a in analyze(events)}
        self.assertEqual(alerts["A1408"].severity, "medium")
        self.assertIn("then added to Administrators", alerts["A1408"].label)
        self.assertEqual((alerts["A1409"].severity, alerts["A1409"].label), ("high", "a freshly created account"))

    def test_tier_zero_group(self):
        alert = only(
            [
                event(
                    4728,
                    MemberName="LAB\\bob",
                    MemberSid="S-1-5-21-1-2-3-1106",
                    TargetUserName="Domain Admins",
                    TargetDomainName="LAB",
                    SubjectUserName="dave",
                    SubjectDomainName="LAB",
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1409", "high"))

    def test_ordinary_group(self):
        self.assertEqual(
            fired([event(4732, MemberName="LAB\\bob", TargetUserName="PrintOpsUsers", SubjectUserName="admin")]), set()
        )

    def test_member_known_by_sid(self):
        alert = only(
            [
                event(
                    4732,
                    MemberName="-",
                    MemberSid="S-1-5-21-1-2-3-501",
                    TargetUserName="Administrators",
                    SubjectUserName="admin",
                )
            ]
        )
        self.assertIn("S-1-5-21-1-2-3-501", alert.evidence[0])

    def test_account_deleted_disabled_reset(self):
        self.assertEqual(only([account(4726, target="intern")]).severity, "medium")
        self.assertEqual(only([account(4725, target="intern")]).severity, "low")
        self.assertEqual(only([account(4724, target="svc", by="admin")]).severity, "low")

    def test_krbtgt_password_reset(self):
        alert = only([account(4724, target="krbtgt", by="admin")])
        self.assertEqual((alert.severity, alert.label), ("critical", "krbtgt password reset"))

    def test_the_system_managing_its_own_accounts_is_quiet(self):
        self.assertEqual(fired([account(4725, target="DefaultAccount", by="SYSTEM")]), set())

    def test_sid_history(self):
        alert = only(
            [
                event(
                    4765,
                    SourceUserName="OLD\\Domain Admins",
                    SourceSid="S-1-5-21-9-9-9-512",
                    TargetUserName="Andrei",
                    TargetDomainName="LAB",
                    TargetSid="S-1-5-21-1-2-3-1105",
                    SubjectUserName="admin",
                    SubjectDomainName="LAB",
                    PrivilegeList="-",
                    SidList="-",
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1411", "high"))

    def test_gpo_link(self):
        alert = only(
            [
                event(
                    5136,
                    SubjectUserName="admin",
                    SubjectDomainName="LAB",
                    ObjectDN="OU=Workstations,DC=lab,DC=test",
                    ObjectType="%5",
                    OperationType="%%14691",
                    AttributeLDAPDisplayName="gPLink",
                    AttributeValue="[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test;0]",
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1412", "medium"))


if __name__ == "__main__":
    unittest.main()
