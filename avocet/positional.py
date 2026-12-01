"""Field layouts for exports that lost the field names.

PowerShell's ``ConvertTo-Json`` and the Event Viewer's CSV export keep a record's values but not
what they were called. Windows changed several Security templates over the years, so a layout is
keyed by the number of values in the record wherever that matters. The rules only read named
fields; :func:`apply_layout` puts the names back for the events they need.

XML exports (Event Viewer, ``wevtutil``, ``ToXml()``) carry the names and never come through here.
"""

from __future__ import annotations

_LOGON_OLD = [  # Windows Vista to the November 2022 updates: 21, 23 and 27 values share this prefix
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
    "RestrictedAdminMode",
    "TargetOutboundUserName",
    "TargetOutboundDomainName",
    "VirtualAccount",
    "TargetLinkedLogonId",
    "ElevatedToken",
]
_LOGON_NEW = [  # Windows 11 22H2 and the November 2022 updates onwards: 28 values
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
    "TransmittedServices",
    "LmPackageName",
    "KeyLength",
    "Status",
    "TargetOutboundUserName",
    "TargetOutboundDomainName",
    "VirtualAccount",
    "TargetLinkedLogonId",
    "WorkstationName",
    "LogonGuid",
    "ProcessName",
    "IpAddress",
    "IpPort",
    "ImpersonationLevel",
    "RestrictedAdminMode",
    "ProcessId",
    "ElevatedToken",
]
_SUBJECT = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"]
_ACCOUNT = ["TargetUserName", "TargetDomainName", "TargetSid"] + _SUBJECT
_GROUP = ["MemberName", "MemberSid"] + _ACCOUNT + ["PrivilegeList"]
_LOGON_FAILED = [
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserName",
    "TargetDomainName",
    "Status",
    "FailureReason",
    "SubStatus",
    "LogonType",
    "LogonProcessName",
    "AuthenticationPackageName",
    "WorkstationName",
    "IpAddress",
    "IpPort",
    "ProcessId",
    "ProcessName",
    "NetworkAccountName",
]
_EXPLICIT_OLD = _SUBJECT + [
    "LogonGuid",
    "TargetUserName",
    "TargetDomainName",
    "TargetServerName",
    "TargetInfo",
    "ProcessId",
    "ProcessName",
    "IpAddress",
    "IpPort",
]
_TICKET = [
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    "ServiceName",
    "ServiceSid",
    "TicketOptions",
    "Status",
    "TicketEncryptionType",
    "PreAuthType",
    "IpAddress",
    "IpPort",
    "CertIssuerName",
    "CertSerialNumber",
    "CertThumbprint",
]
_CREATED_OLD = [
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "SamAccountName",
    "UserPrincipalName",
    "HomeDirectory",
    "HomePath",
    "ScriptPath",
    "UserPath",
    "UserWorkstations",
    "PasswordLastSet",
    "AccountExpires",
    "PrimaryGroupId",
    "AllowedToDelegateTo",
    "OldUacValue",
    "NewUacValue",
    "UserAccountControl",
    "UserParameters",
    "SidHistory",
    "LogonHours",
]
_CREATED_NEW = [
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "PrivilegeList",
    "SamAccountName",
    "DisplayName",
    "UserPrincipalName",
    "HomeDirectory",
    "HomePath",
    "ScriptPath",
    "ProfilePath",
    "UserWorkstations",
    "PasswordLastSet",
    "AccountExpires",
    "PrimaryGroupId",
    "AllowedToDelegateTo",
    "OldUacValue",
    "NewUacValue",
    "UserAccountControl",
    "UserParameters",
    "SidHistory",
    "LogonHours",
]
_SHARE = _SUBJECT + ["ObjectType", "IpAddress", "IpPort", "ShareName"]

#: event id -> {number of values (``None`` for any other count): field names in value order}
LAYOUTS: dict[int, dict[int | None, list[str]]] = {
    104: {None: ["SubjectUserName", "SubjectDomainName", "LogName"]},
    4104: {5: ["MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"]},
    4624: {28: _LOGON_NEW, None: _LOGON_OLD},
    4625: {None: _LOGON_FAILED},
    4648: {
        14: _SUBJECT[:4]
        + [
            "LogonGuid",
            "TargetUserName",
            "TargetDomainName",
            "TargetLogonGuid",
            "TargetServerName",
            "TargetInfo",
            "ProcessId",
            "ProcessName",
            "IpAddress",
            "IpPort",
        ],
        None: _EXPLICIT_OLD,
    },
    4672: {None: _SUBJECT + ["PrivilegeList"]},
    4688: {
        None: _SUBJECT
        + [
            "NewProcessId",
            "NewProcessName",
            "TokenElevationType",
            "ProcessId",
            "CommandLine",
            "TargetUserSid",
            "TargetUserName",
            "TargetDomainName",
            "TargetLogonId",
            "ParentProcessName",
            "MandatoryLabel",
        ]
    },
    4698: {None: _SUBJECT + ["TaskName", "TaskContent"]},
    4699: {None: _SUBJECT + ["TaskName", "TaskContent"]},
    4702: {None: _SUBJECT + ["TaskName", "TaskContent"]},
    4720: {26: _CREATED_NEW, 24: _CREATED_OLD, None: _CREATED_NEW[:7]},
    4722: {None: _ACCOUNT},
    4723: {None: _ACCOUNT},
    4724: {None: _ACCOUNT},
    4725: {None: _ACCOUNT},
    4726: {None: _ACCOUNT},
    4728: {None: _GROUP},
    4732: {None: _GROUP},
    4740: {None: _ACCOUNT},
    4742: {None: ["ComputerAccountChange"] + _ACCOUNT + ["PrivilegeList"]},
    4756: {None: _GROUP},
    4765: {
        None: ["SourceUserName", "SourceSid", "TargetUserName", "TargetDomainName", "TargetSid"]
        + _SUBJECT
        + ["PrivilegeList", "SidList"]
    },
    4766: {
        None: ["SourceUserName", "SourceSid", "TargetUserName", "TargetDomainName", "TargetSid"]
        + _SUBJECT
        + ["PrivilegeList", "SidList"]
    },
    4767: {None: _ACCOUNT},
    4768: {None: _TICKET},
    4769: {
        None: [
            "TargetUserName",
            "TargetDomainName",
            "ServiceName",
            "ServiceSid",
            "TicketOptions",
            "TicketEncryptionType",
            "IpAddress",
            "IpPort",
            "Status",
            "LogonGuid",
            "TransmittedServices",
        ]
    },
    4771: {
        None: [
            "TargetUserName",
            "TargetSid",
            "ServiceName",
            "TicketOptions",
            "Status",
            "PreAuthType",
            "IpAddress",
            "IpPort",
            "CertIssuerName",
            "CertSerialNumber",
            "CertThumbprint",
        ]
    },
    4776: {
        4: ["PackageName", "TargetUserName", "Workstation", "Status"],
        3: ["TargetUserName", "Workstation", "Status"],
    },
    5140: {None: _SHARE + ["ShareLocalPath", "AccessMask", "AccessList"]},
    5145: {None: _SHARE + ["ShareLocalPath", "RelativeTargetName", "AccessMask", "AccessList", "AccessReason"]},
    7034: {None: ["DisplayName", "Info", "Details"]},
    7036: {None: ["DisplayName", "State"]},
    7040: {None: ["DisplayName", "PreviousStartType", "StartType", "ServiceName"]},
    7045: {None: ["ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"]},
    1102: {None: ["SubjectUserName", "SubjectDomainName", "SubjectLogonId"]},
}


def apply_layout(event_id: int, values: list[str], data: dict[str, str]) -> int:
    """Fill ``data`` with the named fields a positional record stands for; returns how many were added."""
    table = LAYOUTS.get(event_id)
    if not table:
        return 0
    names = table.get(len(values)) or table.get(None)
    if not names:
        return 0
    added = 0
    for index, name in enumerate(names):
        if index >= len(values):
            break
        if name not in data:
            data[name] = values[index]
            added += 1
    if event_id == 4768 and len(values) >= 10:
        # Older domain controllers wrote PreAuthType before TicketEncryptionType; tell them apart by shape.
        enc, pre = data.get("TicketEncryptionType", ""), data.get("PreAuthType", "")
        if pre.lower().startswith("0x") and not enc.lower().startswith("0x"):
            data["TicketEncryptionType"], data["PreAuthType"] = pre, enc
    return added
