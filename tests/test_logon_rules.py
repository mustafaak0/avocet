"""Logon and Kerberos rules (A1001-A1105)."""

import unittest

from builders import HOST, analyze, event, fired, only

PUBLIC = "93.184.216.34"


def fail(offset=0, account="alice", ip="10.0.0.5", host=HOST, **extra):
    fields = {
        "TargetUserName": account,
        "TargetDomainName": "LAB",
        "LogonType": "3",
        "Status": "0xc000006d",
        "SubStatus": "0xc000006a",
        "AuthenticationPackageName": "NTLM",
        "WorkstationName": "WS02",
        "IpAddress": ip,
    }
    fields.update(extra)
    return event(4625, offset=offset, host=host, **fields)


def ok(offset=0, account="alice", ip="10.0.0.5", logon_type=3, host=HOST, **extra):
    fields = {
        "TargetUserName": account,
        "TargetDomainName": "LAB",
        "LogonType": str(logon_type),
        "LogonProcessName": "NtLmSsp ",
        "AuthenticationPackageName": "Kerberos",
        "LmPackageName": "-",
        "WorkstationName": "WS02",
        "IpAddress": ip,
        "ElevatedToken": "%%1843",
    }
    fields.update(extra)
    return event(4624, offset=offset, host=host, **fields)


def ticket(
    eid, offset=0, user="helpdesk@LAB.TEST", status="0x0", encryption="0x12", preauth="2", ip="10.0.0.5", **extra
):
    fields = {
        "TargetUserName": user,
        "TargetDomainName": "LAB.TEST",
        "ServiceName": "krbtgt/LAB.TEST",
        "TicketOptions": "0x40810010",
        "TicketEncryptionType": encryption,
        "Status": status,
        "PreAuthType": preauth,
        "IpAddress": ip,
    }
    fields.update(extra)
    return event(eid, offset=offset, **fields)


class Guessing(unittest.TestCase):
    def test_a_burst_of_failures_for_one_account(self):
        alerts = analyze([fail(i * 30) for i in range(10)])
        self.assertEqual({a.rule for a in alerts}, {"A1001"})
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].count, 10)

    def test_a_few_typos_are_not_guessing(self):
        self.assertNotIn("A1001", fired([fail(i * 30) for i in range(3)]))

    def test_slow_guessing_over_a_long_export(self):
        alert = next(a for a in analyze([fail(i * 3600) for i in range(25)]) if a.rule == "A1001")
        self.assertEqual(alert.label, "sustained across the export")

    def test_service_accounts_are_left_alone(self):
        self.assertNotIn("A1001", fired([fail(i, account="SYSTEM") for i in range(20)]))
        self.assertNotIn("A1001", fired([fail(i, account="WS02$") for i in range(20)]))

    def test_the_threshold_is_a_option(self):
        self.assertNotIn("A1001", fired([fail(i * 30) for i in range(10)], failures=20))


class BruteForceFromOneSource(unittest.TestCase):
    def test_many_failures_from_one_address(self):
        alert = only([fail(i, account=f"user{i % 6}", ip="10.0.0.9") for i in range(30)])
        self.assertEqual(alert.rule, "A1002")
        self.assertEqual(alert.severity, "medium")
        self.assertEqual(alert.actor, "10.0.0.9")

    def test_a_few_failures_from_one_address(self):
        self.assertNotIn("A1002", fired([fail(i, account=f"user{i}", ip="10.0.0.9") for i in range(5)]))

    def test_many_accounts_with_few_attempts_each_is_a_spray(self):
        alert = only([fail(i * 5, account=f"user{i // 2}", ip="10.0.0.9") for i in range(16)])
        self.assertEqual(alert.rule, "A1002")
        self.assertEqual(alert.label, "password spraying")
        self.assertEqual(alert.severity, "high")

    def test_failures_without_a_source_are_ignored(self):
        quiet = [
            event(4625, offset=i, TargetUserName="alice", LogonType="2", IpAddress="-", WorkstationName="-")
            for i in range(40)
        ]
        self.assertNotIn("A1002", fired(quiet))


class SuccessAfterFailures(unittest.TestCase):
    def test_success_after_five_failures_from_the_same_source(self):
        alert = only([*[fail(i * 10) for i in range(5)], ok(100)])
        self.assertEqual(alert.rule, "A1003")
        self.assertEqual(alert.severity, "critical")

    def test_success_long_after_the_failures_does_not_count(self):
        self.assertNotIn("A1003", fired([*[fail(i * 10) for i in range(5)], ok(10000)]))

    def test_too_few_failures(self):
        self.assertNotIn("A1003", fired([*[fail(i * 10) for i in range(4)], ok(100)]))

    def test_success_from_another_address_is_labelled(self):
        alert = only([*[fail(i * 10) for i in range(5)], ok(100, ip="10.0.0.77")])
        self.assertEqual(alert.label, "from a different source")


class NtlmAndPublicLogons(unittest.TestCase):
    def ntlm(self, offset=0, **extra):
        fields = {"account": "bob", "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V2"}
        fields.update(extra)
        return ok(offset, **fields)

    def test_ntlm_network_logon_for_a_user(self):
        alert = only([self.ntlm()])
        self.assertEqual(alert.rule, "A1004")
        self.assertEqual(alert.severity, "low")

    def test_ntlmv1_is_reported_as_medium(self):
        self.assertEqual(only([self.ntlm(LmPackageName="NTLM V1")]).severity, "medium")

    def test_machine_accounts_and_kerberos_do_not_count(self):
        self.assertEqual(fired([self.ntlm(account="WS02$")]), set())
        self.assertEqual(fired([ok(0, account="bob")]), set())

    def test_logon_from_a_public_address(self):
        alert = only([ok(0, account="bob", ip=PUBLIC, logon_type=10)])
        self.assertEqual(alert.rule, "A1005")
        self.assertEqual(alert.severity, "high")

    def test_private_and_shared_addresses_are_not_public(self):
        for address in ("10.1.2.3", "100.64.0.9", "fe80::1", "::ffff:10.0.0.8", "169.254.1.1"):
            self.assertNotIn("A1005", fired([ok(0, account="bob", ip=address, logon_type=10)]), address)

    def test_anonymous_logon_from_loopback(self):
        alert = only([ok(0, account="ANONYMOUS LOGON", ip="127.0.0.1")])
        self.assertEqual(alert.rule, "A1009")
        self.assertEqual(alert.severity, "medium")


class SpreadAndShares(unittest.TestCase):
    def test_one_account_on_many_hosts(self):
        alerts = analyze(
            [ok(i, account="carol", host=host, ip=f"10.0.0.{i + 1}") for i, host in enumerate(["A", "B", "C", "D"])]
        )
        self.assertEqual([a.rule for a in alerts], ["A1006"])
        self.assertIn("on 4 hosts", alerts[0].label)

    def test_one_account_on_few_hosts_is_fine(self):
        self.assertNotIn("A1006", fired([ok(i, account="carol", host=host) for i, host in enumerate(["A", "B"])]))

    def test_one_account_from_many_addresses(self):
        alerts = analyze([ok(i, account="carol", ip=f"10.1.{i}.1") for i in range(10)])
        self.assertEqual([a.rule for a in alerts], ["A1006"])
        self.assertIn("from 10 addresses", alerts[0].label)

    def test_admin_share_access(self):
        share = [
            event(
                5140,
                offset=i,
                SubjectUserName="admin",
                SubjectDomainName="LAB",
                ShareName="\\\\*\\C$",
                IpAddress="10.0.0.2",
            )
            for i in range(2)
        ]
        self.assertEqual(only(share).severity, "info")
        wide = [
            event(
                5140,
                offset=i,
                host=host,
                SubjectUserName="admin",
                SubjectDomainName="LAB",
                ShareName="\\\\*\\ADMIN$",
                IpAddress="10.0.0.2",
            )
            for i, host in enumerate(["A", "B", "C", "D"])
        ]
        alert = only(wide)
        self.assertEqual((alert.rule, alert.severity), ("A1007", "medium"))

    def test_ipc_share_access_is_not_reported(self):
        self.assertEqual(fired([event(5140, SubjectUserName="svc", ShareName="\\\\*\\IPC$")]), set())

    def test_executable_written_over_an_admin_share(self):
        alert = only(
            [
                event(
                    5145,
                    SubjectUserName="admin",
                    SubjectDomainName="LAB",
                    ShareName="\\\\*\\C$",
                    RelativeTargetName="Windows\\Temp\\evil.exe",
                    AccessMask="0x2",
                    IpAddress="10.0.0.2",
                )
            ]
        )
        self.assertEqual((alert.rule, alert.severity), ("A1008", "high"))

    def test_reading_over_an_admin_share_is_not_a_write(self):
        self.assertEqual(
            fired(
                [
                    event(
                        5145,
                        SubjectUserName="admin",
                        ShareName="\\\\*\\C$",
                        RelativeTargetName="Windows\\Temp\\evil.exe",
                        AccessMask="0x100081",
                    )
                ]
            ),
            set(),
        )


class Kerberos(unittest.TestCase):
    def test_kerberoasting(self):
        alerts = analyze(
            [ticket(4769, i * 20, encryption="0x17", ServiceName=f"MSSQLSvc/sql{i % 2}:1433") for i in range(5)]
        )
        self.assertEqual([a.rule for a in alerts], ["A1101"])
        self.assertEqual(alerts[0].severity, "high")

    def test_aes_tickets_are_normal(self):
        self.assertEqual(fired([ticket(4769, i * 20) for i in range(20)]), set())

    def test_asrep_roasting(self):
        alerts = analyze(
            [ticket(4768, i, user=f"user{i}@LAB.TEST", encryption="0xffffffff", preauth="0") for i in range(8)]
        )
        self.assertEqual([a.rule for a in alerts], ["A1102"])
        self.assertEqual(alerts[0].severity, "high")

    def test_one_account_without_preauthentication_is_low(self):
        alerts = analyze(
            [ticket(4768, i, user="legacy@LAB.TEST", encryption="0xffffffff", preauth="0") for i in range(3)]
        )
        self.assertEqual(alerts[0].severity, "low")

    def test_a_ticket_for_krbtgt(self):
        alerts = analyze([ticket(4768, 0, user="krbtgt", encryption="0xffffffff", preauth="0")])
        self.assertEqual([a.rule for a in alerts], ["A1103"])
        self.assertEqual(alerts[0].severity, "high")

    def test_tickets_for_a_realm_the_logs_never_show(self):
        events = [ticket(4769, i) for i in range(6)] + [ticket(4769, 100 + i, user="x@EVIL.TEST") for i in range(2)]
        alerts = [a for a in analyze(events) if a.rule == "A1103"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_kerberos_password_guessing(self):
        alerts = analyze([ticket(4771, i, user="alice", status="0x18", ip="10.0.0.9") for i in range(10)])
        self.assertEqual([a.rule for a in alerts], ["A1104"])
        self.assertEqual(alerts[0].severity, "medium")

    def test_kerberos_spraying(self):
        alerts = analyze([ticket(4771, i, user=f"user{i}", status="0x18", ip="10.0.0.9") for i in range(8)])
        self.assertEqual(alerts[0].label, "password spraying")
        self.assertEqual(alerts[0].severity, "high")

    def test_kerberos_guessing_followed_by_success(self):
        events = [ticket(4771, i, user="alice", status="0x18", ip="10.0.0.9") for i in range(10)] + [
            ticket(4769, 200, user="alice@LAB.TEST", ip="10.0.0.9")
        ]
        alerts = analyze(events)
        self.assertEqual(alerts[0].label, "followed by successful ticket requests")

    def test_account_enumeration(self):
        alerts = analyze(
            [
                ticket(4768, i, user=f"nope{i}", status="0x6", encryption="0xffffffff", preauth="-", ip="10.0.0.9")
                for i in range(8)
            ]
        )
        self.assertEqual([a.rule for a in alerts], ["A1105"])

    def test_clock_skew_is_not_counted_as_a_bad_password(self):
        self.assertEqual(fired([ticket(4771, i, user="alice", status="0x25", ip="10.0.0.9") for i in range(20)]), set())


if __name__ == "__main__":
    unittest.main()
