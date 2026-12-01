"""Kerberos rules: roasting, forging and guessing against the KDC, from the client-side events."""

from __future__ import annotations

from collections import Counter

from avocet.analytics.base import Context, analyzer, bursts, counts_by, group, make, route, rule, since, timed
from avocet.model import Event, hex_int
from avocet.util import listing

RC4 = 0x17
#: 4771 / 4768 status codes that mean a wrong password or a locked, disabled or expired account.
BAD_PASSWORD = {0x18, 0x12}
UNKNOWN_USER = 0x6

KERBEROAST = rule(
    "A1101",
    "Kerberoasting",
    "high",
    "kerberos",
    "One account requested many service tickets encrypted with RC4, in a burst or for many services.",
    "RC4 tickets can be cracked offline, which is what a roast is. Find the requesting host and process, reset "
    "the passwords of every service account whose tickets were requested, and rotate them twice for "
    "krbtgt if it appears.",
    ("T1558.003",),
    "Service accounts that never got AES keys request RC4 for every logon. A single request is noise; a burst "
    "from one account across several services is the signal.",
    ("Security 4769",),
)
ASREP = rule(
    "A1102",
    "AS-REP roasting",
    "high",
    "kerberos",
    "One client asked for tickets without pre-authentication for several accounts.",
    "An AS-REP response for an account that does not require pre-authentication can be cracked offline. Remove "
    "the 'do not require Kerberos pre-authentication' flag from the accounts concerned, unless an application "
    "needs it, and reset their passwords.",
    ("T1558.004",),
    "The rare application account that is deliberately set up without pre-authentication. One account from one "
    "client is reported as low; several accounts from one client is the roast.",
    ("Security 4768",),
)
GOLDEN = rule(
    "A1103",
    "Golden ticket indicators",
    "high",
    "kerberos",
    "A ticket-granting ticket requested for krbtgt, or tickets requested for a realm the logs do not otherwise show.",
    "Both are signatures of a forged ticket. On the domain controller, reset the krbtgt password twice "
    "(once, wait for replication, once more), then hunt for the account the forged tickets are used under.",
    ("T1558.001",),
    "Forest trusts and migration tooling produce tickets for other realms; a realm that is simply rare in a "
    "small export is reported as 'outside the usual realm'.",
    ("Security 4768", "Security 4769"),
)
KERB_GUESS = rule(
    "A1104",
    "Kerberos password guessing",
    "medium",
    "kerberos",
    "Many Kerberos pre-authentication failures from one client, against one account or many.",
    "The same reading as A1001/A1002: identify the client, and check whether any of the accounts then obtained "
    "tickets. The label says when that happened.",
    ("T1110", "T1110.003"),
    "An application with an expired password, a user with a saved password that changed, time skew on the "
    "client (status 0x25 is excluded for that reason).",
    ("Security 4771", "Security 4768"),
)
KERB_ENUM = rule(
    "A1105",
    "Kerberos account enumeration",
    "medium",
    "kerberos",
    "One client asked about many account names the domain does not know.",
    "Asking for a ticket for a name that does not exist returns a distinct error, which is how tools map valid "
    "usernames before spraying them. Block the client and expect a spray (A1104) to follow.",
    ("T1087.002",),
    "A stale shortcut or script naming an account that was deleted; a migration or inventory tool.",
    ("Security 4768", "Security 4771"),
)


def _client(event: Event) -> str:
    return event.get("IpAddress", "ClientAddress")


def _realm(event: Event) -> str:
    name = event.get("TargetUserName")
    return name.rsplit("@", 1)[1].lower() if "@" in name else ""


@analyzer
def kerberoasting(ctx: Context) -> list:
    alerts = []
    for (host, account), events in group(
        ctx.select("security", 4769), lambda event: (event.host, event.target_user.lower())
    ).items():
        rc4 = [
            event
            for event in events
            if hex_int(event.get("TicketEncryptionType")) == RC4
            and hex_int(event.get("Status")) == 0
            and not account.endswith("$")
        ]
        if not rc4:
            continue
        services = Counter(event.get("ServiceName") for event in rc4 if event.get("ServiceName"))
        peak, _ = bursts(rc4, ctx.options.window, ctx.options.kerberos)
        if peak < ctx.options.kerberos and len(rc4) < 4 * ctx.options.kerberos and len(services) < 3:
            continue
        alerts.append(
            make(
                KERBEROAST,
                host=host,
                actor=events[0].account,
                summary=f"{len(rc4)} RC4 service tickets requested by {events[0].account} for {len(services)} service(s)",
                evidence=[
                    f"{len(rc4)} RC4-HMAC (0x17) service tickets {route(rc4)}",
                    f"services: {listing(services, 6)}",
                    f"clients: {listing(Counter(_client(event) for event in rc4 if _client(event)))}",
                    f"peak rate: {peak} within {ctx.options.window // 60} minutes",
                ],
                **timed(rc4),
            )
        )
    return alerts


@analyzer
def asrep_roasting(ctx: Context) -> list:
    alerts = []
    plain = [
        event
        for event in ctx.select("security", 4768)
        if hex_int(event.get("Status")) == 0 and event.get("PreAuthType", default="0").strip() in {"", "0"}
    ]
    for (host, client), events in group(plain, lambda event: (event.host, _client(event))).items():
        accounts = Counter(event.target_user.lower() for event in events)
        if len(accounts) < ctx.options.spray and len(accounts) > 1:
            continue
        if len(accounts) == 1 and len(events) < 3:
            continue
        roasting = len(accounts) >= ctx.options.spray
        alerts.append(
            make(
                ASREP,
                host=host,
                actor=client,
                target=listing(accounts, 8),
                summary=f"{len(events)} ticket requests without pre-authentication for {len(accounts)} account(s) from {client}",
                severity="high" if roasting else "low",
                label="" if roasting else "an account that does not require pre-authentication",
                evidence=[
                    f"{len(events)} AS-REP requests {route(events)}",
                    f"accounts: {listing(accounts, 8)}",
                ],
                **timed(events),
            )
        )
    return alerts


@analyzer
def golden_ticket(ctx: Context) -> list:
    alerts = []
    requests = ctx.select("security", 4768, 4769)
    realms = Counter(_realm(event) for event in requests if _realm(event))
    usual = {realm for realm, count in realms.most_common(3) if count >= 5}
    for host, events in group(requests, lambda event: event.host).items():
        krbtgt = [event for event in events if event.eid == 4768 and event.target_user.lower() == "krbtgt"]
        here = Counter(_realm(event) for event in events if _realm(event))
        # The realm a host asks for most is its own, however few samples there are; rarer ones need a track record.
        dominant = {realm for realm, count in here.most_common(2) if count >= 5} | usual
        if here:
            dominant.add(here.most_common(1)[0][0])
        foreign = [event for event in events if _realm(event) and _realm(event) not in dominant | usual]
        if not krbtgt and not foreign:
            continue
        labels = []
        if krbtgt:
            labels.append(f"ticket-granting ticket requested for krbtgt x{len(krbtgt)}")
        if foreign:
            labels.append(
                f"tickets for {len({*map(_realm, foreign)})} realm(s) outside {', '.join(sorted(dominant | usual)) or 'any realm seen'}: {listing(Counter(_realm(event) for event in foreign))}"
            )
        alerts.append(
            make(
                GOLDEN,
                host=host,
                actor=", ".join(sorted({event.target_user for event in krbtgt})),
                summary="; ".join(labels),
                severity="high" if krbtgt else "medium",
                label="" if krbtgt else "tickets for an unseen realm",
                evidence=[
                    *labels,
                    f"clients: {listing(Counter(_client(event) for event in krbtgt + foreign if _client(event)))}",
                ],
                **timed(krbtgt + foreign),
            )
        )
    return alerts


@analyzer
def kerberos_guessing(ctx: Context) -> list:
    alerts = []
    failures = [event for event in ctx.select("security", 4771, 4768) if hex_int(event.get("Status")) in BAD_PASSWORD]
    granted = [event for event in ctx.select("security", 4768, 4769) if hex_int(event.get("Status")) == 0]
    for (host, client), events in group(failures, lambda event: (event.host, _client(event))).items():
        if not client:
            continue
        accounts = Counter(event.target_user.lower() for event in events)
        peak, _ = bursts(events, ctx.options.window, ctx.options.failures)
        spraying = len(accounts) >= ctx.options.spray
        if peak < ctx.options.failures and len(events) < ctx.options.total and not spraying:
            continue
        first = min(event.time for event in events)
        last = max(event.time for event in events)
        followed = [
            event
            for event in granted
            if event.host == host
            and _client(event) == client
            and event.target_user.lower() in accounts
            and first <= event.time <= since(last, ctx.options.grace)
        ]
        alerts.append(
            make(
                KERB_GUESS,
                host=host,
                actor=client,
                target=listing(accounts, 8),
                summary=f"{len(events)} Kerberos pre-authentication failures from {client} against {len(accounts)} account(s)",
                severity="high" if spraying or followed else "",
                label="password spraying"
                if spraying
                else ("followed by successful ticket requests" if followed else ""),
                evidence=[
                    f"{len(events)} failures {route(events)}",
                    f"accounts: {listing(accounts, 8)}",
                    f"status codes: {counts_by(events, lambda event: event.get('Status'))}",
                    *(
                        [
                            f"then {len(followed)} successful ticket request(s) for {', '.join(sorted({event.target_user for event in followed}))}"
                        ]
                        if followed
                        else []
                    ),
                ],
                **timed(events + followed),
            )
        )
    return alerts


@analyzer
def kerberos_enumeration(ctx: Context) -> list:
    alerts = []
    unknown = [event for event in ctx.select("security", 4768, 4771) if hex_int(event.get("Status")) == UNKNOWN_USER]
    for (host, client), events in group(unknown, lambda event: (event.host, _client(event))).items():
        accounts = Counter(event.target_user for event in events if event.target_user)
        if len(accounts) < ctx.options.spray:
            continue
        alerts.append(
            make(
                KERB_ENUM,
                host=host,
                actor=client,
                target=listing([name for name, _ in accounts.most_common(8)], 8),
                summary=f"{len(accounts)} unknown account names requested from {client} (KDC_ERR_C_PRINCIPAL_UNKNOWN)",
                evidence=[
                    f"{len(events)} requests for {len(accounts)} names the domain does not know {route(events)}",
                    f"names: {listing([name for name, _ in accounts.most_common(10)], 10)}",
                ],
                **timed(events),
            )
        )
    return alerts
