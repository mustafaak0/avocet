"""Reports in every format, the anonymizer, the rule catalogue, a benign day, and the command line."""

import csv
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from builders import HOST, analyze, event, fired, xml_event

from avocet.analytics import Context, Options
from avocet.analytics.base import RANK, rule_catalog, run
from avocet.cli import main
from avocet.report import (  # Report is the dataclass; the test class below is named differently
    Report,
    ReportOptions,
    files,
    html,
    markdown,
)
from avocet.scrub import Scrubber

PUBLIC = "93.184.216.34"


def failing_logons(count=10, ip="10.0.0.9"):
    return [
        event(
            4625,
            offset=i * 20,
            TargetUserName="alice",
            TargetDomainName="CORP",
            LogonType="3",
            Status="0xc000006d",
            SubStatus="0xc000006a",
            AuthenticationPackageName="NTLM",
            WorkstationName="WS02",
            IpAddress=ip,
        )
        for i in range(count)
    ]


def report_for(events, **options):
    context = Context(events, Options())
    logset = type("LogSet", (), {"events": events, "sources": [], "notes": []})()
    return Report(logset, context, run(context), ReportOptions(**options))


class ReportOutputs(unittest.TestCase):
    def setUp(self):
        self.events = failing_logons() + [
            event(
                4624,
                offset=300,
                TargetUserName="carol",
                TargetDomainName="CORP",
                LogonType="3",
                IpAddress="10.0.0.5",
                AuthenticationPackageName="NTLM",
                LmPackageName="NTLM V2",
            ),
            event(
                4624,
                offset=400,
                TargetUserName="alice",
                TargetDomainName="CORP",
                LogonType="10",
                IpAddress="10.0.0.9",
                AuthenticationPackageName="NTLM",
                LmPackageName="NTLM V2",
            ),
            event(1102, offset=500, SubjectUserName="bob", SubjectDomainName="CORP", SubjectLogonId="0x3e7"),
        ]
        self.report = report_for(self.events)

    def test_alerts_are_sorted_by_severity_and_grouped_in_catalogue_order(self):
        self.assertEqual([alert.severity for alert in self.report.alerts], ["critical", "high", "medium", "low"])
        self.assertEqual([alert.rule for alert in self.report.alerts], ["A1003", "A1501", "A1001", "A1004"])
        self.assertEqual([category for category, _ in self.report.by_category()], ["logon", "defense"])
        self.assertEqual(self.report.severity_line(), "1 critical · 1 high · 1 medium · 1 low")

    def test_min_severity_hides_low_alerts_but_keeps_the_counts(self):
        report = report_for(self.events, min_severity="high")
        self.assertEqual(sorted(alert.rule for alert in report.shown), ["A1003", "A1501"])
        self.assertIn("1 low", report.severity_line())

    def test_timeline_and_logon_table(self):
        self.assertEqual([entry.what for entry in self.report.entries], ["Audit log cleared"])
        self.assertEqual([row.logon_type for row in self.report.logons], ["RemoteInteractive (RDP)", "Network"])

    def test_markdown_and_json(self):
        text = markdown.render(self.report)
        self.assertIn("## Alerts", text)
        self.assertIn("`A1003`", text)
        data = json.loads(files.json_text(self.report))
        self.assertEqual(len(data["alerts"]), 4)
        self.assertEqual(sorted(data["rules"]), ["A1001", "A1003", "A1004", "A1501"])
        self.assertIn("T1110", data["attack"])
        self.assertEqual(data["summary"]["hosts"], [HOST])

    def test_csv_tables(self):
        self.assertEqual(files.csv_text(["a", "b"], [["x", "line1\nline2"]]), 'a,b\nx,"line1\nline2"\n')
        self.assertEqual(
            len(list(csv.reader(io.StringIO(files.table("alerts", self.report))))), 5
        )  # a header and four alerts
        self.assertEqual(len(list(csv.reader(io.StringIO(files.table("logons", self.report))))), 3)
        self.assertIn("Audit log cleared", files.table("timeline", self.report))

    def test_html_is_self_contained_and_escaped(self):
        hostile = event(
            4688,
            offset=0,
            NewProcessName=r"C:\Windows\Temp\x.exe",
            CommandLine='<script>alert("x")</script> & more',
            TargetUserName="<b>alice</b>",
        )
        text = html.render(report_for([hostile]))
        self.assertNotIn("<script>alert", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("<style>", text)
        self.assertNotIn("<script src", text)
        self.assertNotIn("<link ", text)

    def test_generated_rule_document_covers_every_rule(self):
        text = files.rules_document()
        for rule in rule_catalog():
            self.assertIn(f"### {rule.id} - {rule.title}", text)
            self.assertTrue(rule.advice and rule.false_positives and rule.sources, rule.id)
            if rule.id != "A1801":
                self.assertTrue(rule.attack, rule.id)
        self.assertEqual(len(rule_catalog()), 56)


class Anonymizer(unittest.TestCase):
    def events(self):
        return [
            event(
                4624,
                offset=0,
                host="WIN01.lab.test",
                TargetUserName="WIN01$",
                TargetDomainName="CORP",
                LogonType="3",
                IpAddress="10.1.2.3",
            ),
            event(
                4625,
                offset=1,
                TargetUserName="alice",
                TargetDomainName="CORP",
                IpAddress="10.1.2.3",
                WorkstationName="WS02",
                LogonType="3",
            ),
            event(
                4732,
                offset=2,
                MemberName="-",
                MemberSid="S-1-5-21-1111-2222-3333-501",
                TargetUserName="Administrators",
                TargetDomainName="Builtin",
                SubjectUserName="admin",
                SubjectDomainName="CORP",
            ),
        ]

    def test_names_are_replaced_and_well_known_ones_stay(self):
        scrub = Scrubber(self.events(), "salt").scrub
        self.assertEqual(
            scrub("CORP\\alice on WS01.lab.test from 10.1.2.3 (WS02)"),
            f"domain-01\\user-02 on host-02 from {scrub('10.1.2.3')} (host-03)",
        )
        self.assertNotEqual(scrub("10.1.2.3"), "10.1.2.3")
        self.assertEqual(
            scrub("NT AUTHORITY\\SYSTEM and BUILTIN\\Administrators"),
            "NT AUTHORITY\\SYSTEM and BUILTIN\\Administrators",
        )

    def test_fully_qualified_hosts_their_short_names_and_machine_accounts(self):
        scrub = Scrubber(self.events()).scrub
        full = scrub("WIN01.lab.test")
        self.assertTrue(full.startswith("host-"))
        self.assertEqual(scrub("WIN01$"), full + "$")
        self.assertEqual(scrub("win01"), full)

    def test_domain_sids_keep_their_shape(self):
        scrub = Scrubber(self.events()).scrub
        scrubbed = scrub("SID S-1-5-21-1111-2222-3333-501")
        self.assertIn("S-1-5-21-", scrubbed)
        self.assertNotIn("1111-2222-3333", scrubbed)
        self.assertTrue(scrubbed.endswith("-501"))

    def test_the_salt_decides_the_numbers_and_the_loopback_stays(self):
        self.assertNotEqual(
            Scrubber(self.events(), "a").scrub("10.1.2.3"), Scrubber(self.events(), "b").scrub("10.1.2.3")
        )
        self.assertEqual(Scrubber(self.events()).scrub("127.0.0.1 ::1"), "127.0.0.1 ::1")

    def test_report_outputs_carry_no_real_names_when_anonymized(self):
        report = report_for(self.events() + failing_logons(30, ip="10.1.2.3"), anonymize=True)
        for text in (
            markdown.render(report),
            html.render(report),
            files.json_text(report),
            files.table("alerts", report),
            files.table("logons", report),
        ):
            for name in ("alice", "CORP", "WIN01", "WS02", "10.1.2.3", "1111-2222-3333"):
                self.assertNotIn(name, text, (name, text[:80]))
        self.assertFalse(report_for(self.events()).to_dict()["anonymized"])

    def test_an_empty_log_makes_a_harmless_scrubber(self):
        self.assertEqual(Scrubber([], "salt").scrub("anything"), "anything")


class BenignDay(unittest.TestCase):
    """Ordinary workstation activity: nothing above 'low' may come out of it."""

    def events(self):
        return [
            *[
                event(
                    4624,
                    offset=i,
                    TargetUserName="alice",
                    TargetDomainName="CORP",
                    LogonType="2",
                    IpAddress="-",
                    WorkstationName="-",
                )
                for i in range(5)
            ],
            event(
                4624,
                offset=10,
                TargetUserName="WIN01$",
                TargetDomainName="CORP",
                LogonType="3",
                AuthenticationPackageName="Kerberos",
                LmPackageName="-",
                IpAddress="10.1.2.4",
            ),
            *[
                event(
                    4625,
                    offset=20 + i,
                    TargetUserName="alice",
                    TargetDomainName="CORP",
                    LogonType="2",
                    IpAddress="-",
                    WorkstationName="-",
                )
                for i in range(2)
            ],
            event(
                7045,
                "system",
                offset=30,
                ServiceName="VendorAgent",
                ImagePath=r"C:\Program Files\Vendor\agent.exe",
                StartType="auto start",
                AccountName="LocalSystem",
            ),
            event(
                4698,
                offset=40,
                SubjectUserName="SYSTEM",
                SubjectDomainName="NT AUTHORITY",
                TaskName="\\Microsoft\\Windows\\Vendor\\Job",
                TaskContent='<Task><Actions><Exec><Command>"C:\\Program Files\\Vendor\\job.exe"</Command></Exec></Actions></Task>',
            ),
            event(
                1,
                "sysmon",
                offset=50,
                Image=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                CommandLine='"chrome.exe"',
                ParentImage=r"C:\Windows\explorer.exe",
                User="CORP\\alice",
                IntegrityLevel="Medium",
            ),
            event(
                1,
                "sysmon",
                offset=60,
                Image=r"C:\Windows\System32\cmd.exe",
                CommandLine="cmd /c dir",
                ParentImage=r"C:\Windows\explorer.exe",
                User="CORP\\alice",
                IntegrityLevel="Medium",
            ),
            event(
                1,
                "sysmon",
                offset=70,
                Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                CommandLine="powershell.exe -File C:\\Scripts\\report.ps1",
                ParentImage=r"C:\Windows\explorer.exe",
                User="CORP\\alice",
                IntegrityLevel="Medium",
            ),
            event(
                1,
                "sysmon",
                offset=75,
                Image=r"C:\Windows\System32\whoami.exe",
                CommandLine="whoami /all",
                ParentImage=r"C:\Windows\System32\cmd.exe",
                User="CORP\\alice",
                IntegrityLevel="Medium",
            ),
            event(
                13,
                "sysmon",
                offset=80,
                TargetObject=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Vendor",
                Details='"C:\\Program Files\\Vendor\\u.exe" -s',
                Image=r"C:\Windows\System32\msiexec.exe",
                User="NT AUTHORITY\\SYSTEM",
            ),
            event(
                10,
                "sysmon",
                offset=90,
                SourceImage=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
                TargetImage=r"C:\Windows\system32\lsass.exe",
                GrantedAccess="0x1010",
            ),
            event(
                3,
                "sysmon",
                offset=95,
                Image=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                DestinationIp=PUBLIC,
                DestinationPort="443",
                User="CORP\\alice",
            ),
            event(
                5140,
                offset=100,
                SubjectUserName="WIN01$",
                SubjectDomainName="CORP",
                ShareName="\\\\*\\IPC$",
                IpAddress="10.1.2.5",
            ),
            event(
                4720,
                offset=110,
                TargetUserName="temp_contractor",
                TargetDomainName="CORP",
                SubjectUserName="admin",
                SubjectDomainName="CORP",
                NewUacValue="0x15",
            ),
            event(
                4104,
                "powershell",
                offset=120,
                ScriptBlockId="{3333}",
                ScriptBlockText="Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
                MessageNumber="1",
                MessageTotal="1",
            ),
        ]

    def test_nothing_above_low(self):
        alerts = analyze(self.events())
        too_high = [
            (alert.rule, alert.severity, alert.summary) for alert in alerts if RANK[alert.severity] < RANK["low"]
        ]
        self.assertEqual(too_high, [])
        self.assertEqual(fired(self.events()), {"A1401", "A1403", "A1405", "A1408", "A1601"})


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "Security.xml")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(self.export())
        self.out = io.StringIO()

    def export(self):
        from builders import event_viewer_export

        logon = xml_event(
            4624, named={"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "10", "IpAddress": PUBLIC}
        )
        return event_viewer_export(
            logon, xml_event(1102, offset=60, named={"SubjectUserName": "bob", "SubjectDomainName": "CORP"})
        )

    def run_cli(self, *args):
        self.out = io.StringIO()
        with redirect_stdout(self.out):
            code = main(list(args))
        return code, self.out.getvalue()

    def tearDown(self):
        self.folder.cleanup()

    def test_scan_prints_and_writes_every_file(self):
        out_dir = os.path.join(self.folder.name, "out")
        code, text = self.run_cli("scan", self.path, "--out", out_dir, "--top", "3")
        self.assertEqual(code, 0, text)
        self.assertIn("A1501", text)
        self.assertIn("A1005", text)
        written = sorted(name for _, _, names in os.walk(out_dir) for name in names)
        self.assertEqual(
            written, ["alerts.csv", "logons.csv", "report.html", "report.md", "results.json", "timeline.csv"]
        )
        results = os.path.join(out_dir, os.listdir(out_dir)[0], "results.json")
        with open(results, encoding="utf-8") as handle:
            self.assertEqual(len(json.load(handle)["alerts"]), 2)

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("scan", self.path, "--no-out", "--fail-on", "critical")[0], 0)
        self.assertEqual(self.run_cli("scan", self.path, "--no-out", "--fail-on", "high")[0], 3)
        self.assertEqual(self.run_cli("scan", self.path, "--no-out", "--fail-on", "info")[0], 3)
        self.assertEqual(self.run_cli("info", os.path.join(self.folder.name, "missing.xml"))[0], 2)
        self.assertEqual(self.run_cli("rules", "--id", "A9999")[0], 2)

    def test_info_rules_and_docs(self):
        code, text = self.run_cli("info", self.path)
        self.assertEqual(code, 0)
        self.assertIn("2 event(s)", text)
        self.assertIn("hosts     1:", text)
        code, text = self.run_cli("rules")
        self.assertIn("56 rules", text)
        self.assertIn("A1001", text)
        code, text = self.run_cli("rules", "--id", "A1001")
        self.assertIn("Password guessing", text)
        target = os.path.join(self.folder.name, "RULES.md")
        self.assertEqual(self.run_cli("rules-doc", target)[0], 0)
        with open(target, encoding="utf-8") as handle:
            self.assertIn("### A1802", handle.read())

    def test_tables_and_indicators(self):
        code, text = self.run_cli("timeline", self.path, "--limit", "5")
        self.assertEqual(code, 0)
        self.assertIn("Audit log cleared", text)
        csv_path = os.path.join(self.folder.name, "t.csv")
        self.run_cli("timeline", self.path, "--csv", csv_path)
        with open(csv_path, encoding="utf-8") as handle:
            self.assertIn("time,host,event", handle.read())
        code, text = self.run_cli("logons", self.path)
        self.assertIn("RemoteInteractive (RDP)", text)
        ioc_path = os.path.join(self.folder.name, "iocs.txt")
        with open(ioc_path, "w", encoding="utf-8") as handle:
            handle.write("# scanner\n" + PUBLIC + "\n")
        code, text = self.run_cli("scan", self.path, "--no-out", "--ioc", ioc_path)
        self.assertEqual(code, 0)
        self.assertIn("A1802", text)
        with open(ioc_path, "w", encoding="utf-8") as handle:
            handle.write("nothing useful here\n")
        self.assertEqual(self.run_cli("scan", self.path, "--no-out", "--ioc", ioc_path)[0], 2)

    def test_anonymize_on_the_command_line(self):
        code, text = self.run_cli("scan", self.path, "--no-out", "--anonymize")
        self.assertNotIn("alice", text)
        self.assertNotIn(HOST, text)
        self.assertIn("host-01", text)


if __name__ == "__main__":
    unittest.main()
