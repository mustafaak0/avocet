"""Loaders: every export shape, plus the model helpers they lean on."""

import json
import os
import tempfile
import unittest

from builders import HOST, at, event_viewer_export, wevtutil_output, xml_event

from avocet import loaders
from avocet.loaders import LoadError, LoadOptions, load
from avocet.model import classify, hex_int, is_address, is_machine_account, is_public, parse_time, split_account

LOGON_OLD = [
    "S-1-5-18",
    "SYSTEM",
    "NT AUTHORITY",
    "0x3e7",
    "S-1-5-21-1-2-3-1105",
    "alice",
    "LAB",
    "0x8a1b",
    "3",
    "NtLmSsp ",
    "NTLM",
    "WS02",
    "{a}",
    "-",
    "NTLM V2",
    "128",
    "0x1a2",
    r"C:\Windows\System32\svchost.exe",
    "10.0.0.5",
    "49237",
    "%%1833",
]
LOGON_NEW = [
    "S-1-5-18",
    "SYSTEM",
    "NT AUTHORITY",
    "0x3e7",
    "S-1-5-21-1-2-3-1105",
    "alice",
    "LAB",
    "0x8a1b",
    "3",
    "NtLmSsp ",
    "NTLM",
    "-",
    "NTLM V2",
    "128",
    "0x0",
    "-",
    "-",
    "-",
    "-",
    "WS02",
    "{a}",
    r"C:\Windows\System32\svchost.exe",
    "10.0.0.5",
    "49237",
    "%%1833",
    "-",
    "0x1a2",
    "%%1843",
]
EPOCH_MS = int(at(0).timestamp() * 1000) + 123  # what PowerShell 5.1 writes for BASE and 123 ms
_NAMES_OLD = [
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "LogonType",
    "LogonProcessName",
    "AuthenticationPackageName",
    "WorkstationName",
    "LogonGuid",
    "TransmittedServices",
    "LmPackageName",
    "KeyLength",
    "ProcessId",
    "ProcessName",
    "IpAddress",
    "IpPort",
    "ImpersonationLevel",
]


class Helpers(unittest.TestCase):
    def test_parse_time_shapes(self):
        self.assertEqual(parse_time("2026-11-30T14:00:00.1234567Z"), at(0).replace(microsecond=123456))
        self.assertEqual(parse_time("2026-11-30T16:00:00.123456+02:00"), at(0).replace(microsecond=123456))
        self.assertEqual(parse_time(f"/Date({EPOCH_MS})/"), at(0).replace(microsecond=123000))
        self.assertEqual(parse_time("2026-11-30 14:00:00"), at(0))
        self.assertEqual(parse_time(at(0).timestamp()), at(0))
        self.assertIsNone(parse_time("-"))
        self.assertIsNone(parse_time("not a time"))
        self.assertIsNone(None)

    def test_split_account(self):
        self.assertEqual(split_account("LAB\\alice"), ("alice", "LAB"))
        self.assertEqual(split_account("alice@lab.test", "ignored"), ("alice", "lab.test"))
        self.assertEqual(split_account("alice", "-"), ("alice", ""))

    def test_machine_accounts(self):
        self.assertTrue(is_machine_account("WS01$"))
        self.assertTrue(is_machine_account("SYSTEM"))
        self.assertTrue(is_machine_account("DWM-3"))
        self.assertFalse(is_machine_account("alice"))

    def test_public_addresses(self):
        for address in ("8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8"):
            self.assertTrue(is_public(address), address)
        for address in (
            "10.0.0.1",
            "172.16.5.5",
            "192.168.1.1",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "not-an-address",
        ):
            self.assertFalse(is_public(address), address)

    def test_hex_int_and_addresses(self):
        self.assertEqual(hex_int("0x1010"), 0x1010)
        self.assertEqual(hex_int("0xC000006A"), 0xC000006A)
        self.assertEqual(hex_int("1010"), 0x1010)
        self.assertEqual(hex_int(""), 0)
        self.assertTrue(is_address("::1"))
        self.assertFalse(is_address("-"))

    def test_classify_by_channel_and_provider(self):
        self.assertEqual(classify("Security", "Microsoft-Windows-Security-Auditing"), "security")
        self.assertEqual(classify("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"), "sysmon")
        self.assertEqual(classify("", "Service Control Manager"), "system")
        self.assertEqual(classify("", "", 4624), "security")
        self.assertEqual(classify("", "", 7045), "other")
        self.assertEqual(
            classify("Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender"), "defender"
        )


class Xml(unittest.TestCase):
    def load_text(self, text: str, fmt="xml", **options):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "export." + fmt)
            with open(path, "wb") as handle:
                handle.write(text.encode("utf-8") if isinstance(text, str) else text)
            return load([path], LoadOptions(**options))

    def test_wevtutil_output_has_nothing_between_events(self):
        logon = xml_event(4624, named=dict(zip(_NAMES_OLD, LOGON_OLD, strict=False)), record=452811)
        logset = self.load_text(
            wevtutil_output(
                logon,
                xml_event(
                    4688, offset=5, named={"NewProcessName": r"C:\Windows\System32\whoami.exe", "CommandLine": "whoami"}
                ),
            )
        )
        self.assertEqual([e.eid for e in logset.events], [4624, 4688])
        event = logset.events[0]
        self.assertEqual((event.channel, event.computer, event.record_id), ("security", HOST, "452811"))
        self.assertEqual(event.target_user, "alice")
        self.assertEqual(event.logon_type, 3)
        self.assertEqual(event.get("LmPackageName"), "NTLM V2")
        self.assertEqual(event.time, at(0).replace(microsecond=123456))
        self.assertEqual(event.ref, "export.xml #452811")

    def test_an_events_wrapper_is_not_an_event(self):
        logset = self.load_text(event_viewer_export(xml_event(1102), xml_event(1102, offset=1)))
        self.assertEqual(len(logset.events), 2)

    def test_rendered_message_and_system_section(self):
        text = event_viewer_export(
            xml_event(
                104,
                "system",
                sid="S-1-5-21-1-2-3-1106",
                process="812",
                message="The <b>Security</b> log file was cleared.",
            )
        )
        logset = self.load_text(text)
        event = logset.events[0]
        self.assertEqual(event.sid, "S-1-5-21-1-2-3-1106")
        self.assertEqual(event.process_id, "812")
        self.assertEqual(event.message, "The <b>Security</b> log file was cleared.")
        self.assertEqual(event.channel, "system")

    def test_unnamed_values_get_their_names_back(self):
        logset = self.load_text(
            wevtutil_output(
                xml_event(104, "system", unnamed=["alice", "LAB", "System"]),
                xml_event(1102, unnamed=["bob", "LAB", "0x3e7"]),
            )
        )
        self.assertEqual(
            (logset.events[0].layout, logset.events[0].get("LogName"), logset.events[0].subject_user),
            ("positional", "System", "alice"),
        )
        self.assertEqual(logset.events[1].get("SubjectUserName"), "bob")

    def test_mixed_named_and_unnamed_values_keep_their_names(self):
        logset = self.load_text(
            wevtutil_output(
                xml_event(
                    7036, "system", named={"param1": "Windows Event Log", "param2": "running"}, unnamed=["45007600"]
                )
            )
        )
        self.assertEqual(logset.events[0].layout, "named")
        self.assertEqual(logset.events[0].pos(2), "45007600")

    def test_a_corrupt_event_is_counted_not_fatal(self):
        broken = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID>'
        logset = self.load_text(wevtutil_output(xml_event(4624), broken, xml_event(4625, offset=3)))
        self.assertEqual([e.eid for e in logset.events], [4624, 4625])
        self.assertEqual(logset.sources[0].skipped, 1)

    def test_encoding_utf16_with_bom_and_ansi(self):
        text = event_viewer_export(xml_event(1102, host="BILGISAYAR-01"))
        self.assertEqual(self.load_text(text.encode("utf-16")).events[0].host, "BILGISAYAR-01")
        self.assertEqual(self.load_text(text.encode("utf-8-sig")).events[0].host, "BILGISAYAR-01")
        self.assertEqual(self.load_text(text.encode("utf-16-le")).events[0].host, "BILGISAYAR-01")

    def test_channel_and_computer_overrides(self):
        logset = self.load_text(
            wevtutil_output(xml_event(4625, channel="", host="")), channel="Security", computer="OVERRIDE"
        )
        self.assertEqual((logset.events[0].channel, logset.events[0].host), ("security", "OVERRIDE"))

    def test_nothing_readable_is_an_error(self):
        with self.assertRaises(LoadError):
            self.load_text("<Events></Events>")
        with self.assertRaises(LoadError):
            self.load_text("hello there", fmt="log")

    def test_a_directory_is_walked_and_unknown_extensions_are_sniffed(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "a.xml"), "w", encoding="utf-8") as handle:
                handle.write(event_viewer_export(xml_event(1102)))
            os.makedirs(os.path.join(folder, "sub"))
            with open(os.path.join(folder, "sub", "b.txt"), "w", encoding="utf-8") as handle:
                handle.write(wevtutil_output(xml_event(104, "system", offset=1)))
            with open(os.path.join(folder, "notes.md"), "w", encoding="utf-8") as handle:
                handle.write("# not a log")
            logset = load([folder])
        self.assertEqual(sorted(e.eid for e in logset.events), [104, 1102])
        self.assertTrue(any("notes.md" in note for note in logset.notes))


class Json(unittest.TestCase):
    def load_json(self, data, **options):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "export.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(data if isinstance(data, str) else json.dumps(data))
            return load([path], LoadOptions(**options))

    def powershell_row(self, eid, values, when=None):
        return {
            "Id": eid,
            "LogName": "Security",
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "MachineName": HOST,
            "TimeCreated": when if when is not None else f"/Date({EPOCH_MS})/",
            "RecordId": 452811,
            "UserId": "S-1-5-18",
            "ProcessId": 452,
            "Properties": [{"value": value} for value in values],
            "Message": "A logon.",
        }

    def test_powershell_5_1_wrapper_and_positional_values(self):
        data = {
            "value": [
                self.powershell_row(4624, LOGON_OLD),
                self.powershell_row(4624, LOGON_NEW, "2026-11-30T14:00:05.0000000Z"),
            ],
            "Count": 2,
        }
        logset = self.load_json(data)
        old, new = logset.events
        self.assertEqual(
            (old.layout, old.target_user, old.get("IpAddress"), old.get("WorkstationName")),
            ("positional", "alice", "10.0.0.5", "WS02"),
        )
        self.assertEqual(old.time, at(0).replace(microsecond=123000))
        self.assertEqual(
            (new.get("IpAddress"), new.get("WorkstationName"), new.get("ProcessId")), ("10.0.0.5", "WS02", "0x1a2")
        )
        self.assertEqual((new.time, new.record_id, new.sid, new.message), (at(5), "452811", "S-1-5-18", "A logon."))

    def test_a_bare_array_and_json_lines(self):
        rows = [self.powershell_row(4625, LOGON_OLD[:17]), self.powershell_row(4625, LOGON_OLD[:17])]
        self.assertEqual(len(self.load_json(rows).events), 2)
        lines = "\n".join(json.dumps(row) for row in rows)
        self.assertEqual(len(self.load_json(lines).events), 2)

    def test_a_time_without_a_zone_is_taken_as_utc_and_counted_when_missing(self):
        logset = self.load_json([self.powershell_row(1102, ["bob", "LAB", "0x1"], when="")])
        self.assertEqual(logset.undated, 1)
        self.assertTrue(any("no usable timestamp" in note for note in logset.notes))

    def test_named_fields_from_a_third_party_export(self):
        row = {
            "EventId": 4769,
            "Channel": "Security",
            "Computer": HOST,
            "Timestamp": "2026-11-30 14:00:00.123",
            "Source": "Microsoft-Windows-Security-Auditing",
            "TargetUserName": "helpdesk@LAB.TEST",
            "ServiceName": "MSSQLSvc/sql:1433",
            "TicketEncryptionType": "0x17",
            "Status": "0x0",
            "IpAddress": "10.0.0.5",
        }
        event = self.load_json([row]).events[0]
        self.assertEqual(
            (event.layout, event.target_user, event.get("ServiceName")), ("named", "helpdesk", "MSSQLSvc/sql:1433")
        )
        self.assertEqual(event.time, at(0).replace(microsecond=123000))

    def test_a_row_that_carries_xml(self):
        row = {
            "TimeCreated": "2026-11-30T14:00:00Z",
            "Xml": xml_event(7045, "system", named={"ServiceName": "x", "ImagePath": "C:\\x.exe"}),
        }
        event = self.load_json([row]).events[0]
        self.assertEqual((event.eid, event.channel, event.get("ImagePath")), (7045, "system", "C:\\x.exe"))

    def test_rows_without_an_event_id_are_skipped(self):
        logset = self.load_json(
            [
                {
                    "Id": 4624,
                    "Properties": [
                        {"value": "S-1-5-18"},
                        {"value": "SYSTEM"},
                        {"value": "NT AUTHORITY"},
                        {"value": "0x3e7"},
                    ],
                },
                {"no": "id"},
                self.powershell_row(1102, ["bob", "LAB", "0x1"]),
            ]
        )
        self.assertEqual([e.eid for e in logset.events], [4624, 1102])
        self.assertEqual((logset.events[0].subject_user, logset.events[1].subject_user), ("SYSTEM", "bob"))
        self.assertEqual(logset.sources[0].skipped, 1)

    def test_invalid_json_is_an_error(self):
        with self.assertRaises(LoadError):
            self.load_json("{not json")


class Csv(unittest.TestCase):
    def load_csv(self, text, **options):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "export.csv")
            with open(path, "w", encoding="utf-8-sig", newline="") as handle:
                handle.write(text)
            return load([path], LoadOptions(**options))

    def test_header_driven_csv(self):
        text = "EventId,Computer,Timestamp,Channel,TargetUserName,ServiceName,TicketEncryptionType,Status\n4769,WS01.lab.test,2026-11-30 14:00:00.000,Security,helpdesk@LAB.TEST,MSSQLSvc/sql,0x17,0x0\n"
        event = self.load_csv(text).events[0]
        self.assertEqual((event.eid, event.target_user, event.get("ServiceName")), (4769, "helpdesk", "MSSQLSvc/sql"))

    def test_semicolon_delimiter_and_replacement_strings(self):
        header = "EventID;MachineName;TimeGenerated;Source;ReplacementStrings\n"
        text = (
            header
            + '4624;WS01.lab.test;11/30/2026 02:00:00 PM;Microsoft-Windows-Security-Auditing;"'
            + ";".join(LOGON_OLD)
            + '"\n'
        )
        event = self.load_csv(text, channel="Security").events[0]
        self.assertEqual(
            (event.layout, event.target_user, event.get("IpAddress"), event.channel),
            ("positional", "alice", "10.0.0.5", "security"),
        )

    def test_empty_file_is_an_error(self):
        with self.assertRaises(LoadError):
            self.load_csv("EventID,Computer\n")


class Evtx(unittest.TestCase):
    def test_a_file_with_the_wrong_header_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "fake.evtx")
            with open(path, "wb") as handle:
                handle.write(b"not an evtx file")
            with self.assertRaises(LoadError):
                load([path])

    def test_disabled_on_request(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.evtx")
            with open(path, "wb") as handle:
                handle.write(b"ElfFile\x00\x00\x00")
            with self.assertRaises(LoadError):
                load([path], LoadOptions(no_evtx=True))

    def test_decode_fallbacks(self):
        self.assertEqual(loaders.decode("Merhaba dünya".encode())[0], "Merhaba dünya")
        self.assertEqual(loaders.decode(b"\xff\xfe" + "Merhaba dünya".encode("utf-16-le"))[0], "Merhaba dünya")
        self.assertEqual(
            loaders.decode('<?xml version="1.0" encoding="windows-1254"?>Türkiye'.encode("cp1254"))[0],
            '<?xml version="1.0" encoding="windows-1254"?>Türkiye',
        )
        text, note = loaders.decode(b"<Event>\xff</Event>")
        self.assertTrue(note and text)  # replaced or read with the system code page, never an exception


if __name__ == "__main__":
    unittest.main()
