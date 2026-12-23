"""SSHD log line parser resistant to space-in-username log injection."""

import ipaddress
import re
import time
from store import Event

_TRAIL = r"(?:\s+ssh2(?::\s+.+)?)?(?:\s+\[preauth\])?\s*$"
_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(.+) from ([0-9a-fA-F:.]+) port \d+" + _TRAIL)
_OK_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port \d+" + _TRAIL)
_INV_RE = re.compile(r"Invalid user (.+) from ([0-9a-fA-F:.]+) port \d+" + _TRAIL)


def _norm_ip(raw_ip: str) -> str:
    try:
        ip = ipaddress.ip_address(raw_ip)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        return ""


def parse_sshd(raw: str, host: str = "localhost", ts: float | None = None) -> Event:
    now = time.time() if ts is None else ts
    if m := _FAIL_RE.search(raw):
        return Event(now, host, "sshd", "medium", "ssh_fail", m.group(1).strip(), _norm_ip(m.group(2)), "Failed login", raw)
    if m := _OK_RE.search(raw):
        return Event(now, host, "sshd", "info", "ssh_success", m.group(1).strip(), _norm_ip(m.group(2)), "Accepted login", raw)
    if m := _INV_RE.search(raw):
        return Event(now, host, "sshd", "low", "ssh_invalid_user", m.group(1).strip(), _norm_ip(m.group(2)), "Invalid user", raw)
    return Event(now, host, "sshd", "info", "ssh_other", "", "", raw, raw)
