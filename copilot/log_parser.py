"""Deterministic parser for Cisco IOS-style syslog lines. No LLM needed for this part."""
import re
from typing import Optional

from .schema import ParsedLog, SEVERITY_NAMES

# Optional leading host, optional '*' or '.', timestamp like 'Dec  1 10:15:22.123'
_TS = r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
_LINE = re.compile(
    rf"^\s*(?:(?P<host>[A-Za-z][\w.-]*)\s+)?(?:\d+:\s*)?[*.]?{_TS}?:?\s*"
    r"%(?P<facility>[A-Z0-9_]+)-(?P<sev>[0-7])-(?P<mnem>[A-Z0-9_]+):\s*(?P<msg>.*)$"
)
_IFACE = re.compile(
    r"\b((?:Gigabit|TenGigabit|Fast)?Ethernet\d+(?:/\d+)+(?:\.\d+)?|"
    r"(?:Gi|Te|Fa|Eth)\d+(?:/\d+)+(?:\.\d+)?|Port-channel\d+|Po\d+|Vlan\d+)\b"
)


def parse_line(raw: str) -> Optional[ParsedLog]:
    """Return a ParsedLog, or None if the line is not a recognizable IOS syslog message."""
    raw = raw.strip()
    m = _LINE.match(raw)
    if not m:
        return None
    sev = int(m.group("sev"))
    msg = m.group("msg").strip()
    iface = _IFACE.search(msg)
    return ParsedLog(
        raw=raw, message=msg, timestamp=m.group("ts"), host=m.group("host"),
        facility=m.group("facility"), severity=sev, severity_name=SEVERITY_NAMES[sev],
        mnemonic=m.group("mnem"), interface=iface.group(1) if iface else None,
    )
