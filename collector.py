"""UDP syslog receiver and RFC 3164 timestamp normalizer across year boundaries."""

import re
import socket
import time
from datetime import datetime, timezone

from parsers.nginx import parse_nginx
from parsers.sshd import parse_sshd
from store import Event, EventStore

_SYSLOG_3164_RE = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([a-zA-Z0-9_.-]+)(?:\[\d+\])?:\s*(.*)$"
)


def parse_syslog_timestamp(ts_str: str, reference: datetime | None = None) -> float:
    """Parse classic RFC 3164 timestamp (no year) safely across Dec 31 -> Jan 1 rollover."""
    ref = reference or datetime.now(timezone.utc)
    year = ref.year
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    # If log says Dec 31 and clock just rolled to Jan 1, subtract one year
    if (dt - ref).total_seconds() > 86400 * 30:
        dt = dt.replace(year=year - 1)
    elif (ref - dt).total_seconds() > 86400 * 335:
        dt = dt.replace(year=year + 1)
    return dt.timestamp()


def normalize_syslog_message(
    raw_msg: str,
    sender_ip: str = "127.0.0.1",
    reference_dt: datetime | None = None,
) -> Event:
    text = raw_msg.strip()
    m = _SYSLOG_3164_RE.match(text)
    if not m:
        ts = reference_dt.timestamp() if reference_dt else time.time()
        return Event(ts, sender_ip, "syslog", "info", "syslog_raw", "", sender_ip, text, text)

    ts_part, host, app, body = m.groups()
    ts = parse_syslog_timestamp(ts_part, reference=reference_dt)
    app_lower = app.lower()
    if "sshd" in app_lower:
        return parse_sshd(body, host=host, ts=ts)
    if "nginx" in app_lower:
        return parse_nginx(body, host=host, ts=ts)
    return Event(ts, host, app_lower, "info", "syslog_generic", "", "", body, text)


class SyslogUDPCollector:
    def __init__(self, store: EventStore, host: str = "127.0.0.1", port: int = 5514) -> None:
        self.store = store
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.host, self.port = self.sock.getsockname()

    def receive_once(self, timeout: float = 2.0) -> Event:
        self.sock.settimeout(timeout)
        data, addr = self.sock.recvfrom(8192)
        ev = normalize_syslog_message(data.decode("utf-8", errors="replace"), sender_ip=addr[0])
        self.store.insert(ev)
        return ev

    def close(self) -> None:
        self.sock.close()
