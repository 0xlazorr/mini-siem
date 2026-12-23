"""Nginx Common/Combined access log parser."""

import re
import time
from store import Event

_NGINX_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"]+?)\s+HTTP/\d\.\d"\s+(\d{3})\s+(\d+)'
)


def parse_nginx(raw: str, host: str = "localhost", ts: float | None = None) -> Event:
    now = time.time() if ts is None else ts
    m = _NGINX_RE.match(raw.strip())
    if not m:
        return Event(now, host, "nginx", "info", "http_other", "", "", raw, raw)

    ip, user, _dt, method, path, status_str, _bytes = m.groups()
    user_clean = "" if user == "-" else user
    status = int(status_str)

    if status in (401, 403):
        etype, sev = "http_auth_fail", "medium"
    elif status == 404:
        etype, sev = "http_not_found", "low"
    elif status >= 500:
        etype, sev = "http_server_error", "high"
    else:
        etype, sev = "http_access", "info"

    msg = f"{method} {path} -> {status}"
    return Event(now, host, "nginx", sev, etype, user_clean, ip, msg, raw)
