"""Avocet: Windows event-log triage for SOC analysts and incident responders.

Avocet sifts exported Windows event logs and surfaces what an analyst needs
first: who failed to log in and who got in, what was asked of Kerberos, what
touched LSASS, what was made persistent, what was switched off before it - as
alerts with the events to prove them.
"""

__version__ = "0.1.0"

#: MITRE ATT&CK Enterprise version the rule mappings were reviewed against.
ATTACK_VERSION = "20.1"
