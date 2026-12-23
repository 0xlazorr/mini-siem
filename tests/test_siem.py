"""Tests for Mini SIEM."""

import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from alert import AlertNotifier
from collector import SyslogUDPCollector, parse_syslog_timestamp
from engine import RuleEngine
from parsers.nginx import parse_nginx
from parsers.sshd import parse_sshd
from store import Event, EventStore
from web import create_app


def test_100k_events_insert_and_query_fast():
    store = EventStore()
    batch = [
        Event(1000.0 + (i % 120), "h1", "sshd", "medium", "ssh_fail", "root", f"10.0.{i % 16}.{i % 250}", "fail", "raw")
        for i in range(100_000)
    ]
    store.insert_many(batch)
    res = store.query(event_type="ssh_fail", src_ip="10.0.1.1", since_ts=1060.0)
    assert len(res) > 0
    pruned = store.prune_older_than(retention_seconds=60.0, now=1120.0)
    assert pruned > 0


def test_udp_syslog_collector_and_year_rollover():
    store = EventStore()
    collector = SyslogUDPCollector(store, host="127.0.0.1", port=0)
    try:
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        msg = b"<38>Dec 23 08:10:00 web01 sshd[99]: Failed password for admin from 203.0.113.5 port 4422 ssh2"
        sender.sendto(msg, (collector.host, collector.port))
        sender.close()
        ev = collector.receive_once(timeout=2.0)
        assert ev.event_type == "ssh_fail"
        assert ev.src_ip == "203.0.113.5"
        assert ev.host == "web01"
    finally:
        collector.close()

    # Dec 31 log arriving at 00:00:02 on Jan 1 must resolve to previous year
    ref = datetime(2027, 1, 1, 0, 0, 2, tzinfo=timezone.utc)
    ts = parse_syslog_timestamp("Dec 31 23:59:58", reference=ref)
    assert datetime.fromtimestamp(ts, tz=timezone.utc).year == 2026


def test_sshd_and_nginx_parsers():
    e1 = parse_sshd("Failed password for invalid user bad actor from 192.0.2.1 port 2222 ssh2 [preauth]", ts=100.0)
    assert e1.event_type == "ssh_fail" and e1.src_ip == "192.0.2.1"
    e2 = parse_sshd("Accepted publickey for alice from 192.0.2.2 port 3333 ssh2", ts=101.0)
    assert e2.event_type == "ssh_success"
    e3 = parse_nginx('198.51.100.4 - bob [23/Dec/2026:08:00:00 +0000] "GET /admin HTTP/1.1" 401 128', ts=102.0)
    assert e3.event_type == "http_auth_fail" and e3.src_ip == "198.51.100.4" and e3.user == "bob"


def test_rule_engine_cooldown_sql_injection_guard_and_alert(tmp_path: Path):
    store = EventStore()
    now = 1000.0
    store.insert_many([
        Event(now - i, "h", "sshd", "medium", "ssh_fail", "root", "198.51.100.7", "fail", "raw")
        for i in range(5)
    ])

    engine = RuleEngine(Path(__file__).resolve().parent.parent / "rules.yaml")
    alerts1 = engine.evaluate(store, now=now)
    assert len(alerts1) == 1 and alerts1[0]["key"] == "198.51.100.7"
    assert engine.evaluate(store, now=now + 10) == []

    # Disallowed SQL group_by column must be rejected
    bad_yaml = tmp_path / "bad_rules.yaml"
    bad_yaml.write_text(
        "rules:\n  - id: sqli\n    event_type: ssh_fail\n    group_by: 'src_ip; DROP TABLE events'\n    threshold: 1\n    window_seconds: 60\n    cooldown_seconds: 60\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="disallowed group_by"):
        RuleEngine(bad_yaml)

    sent: list[tuple[str, bytes]] = []
    notifier = AlertNotifier(discord_webhook_url="https://discord.test/webhook/secret", sender=lambda u, b: sent.append((u, b)))
    notifier.send(alerts1[0])
    assert len(sent) == 1 and b"198.51.100.7" in sent[0][1]


def test_flask_xss_escaping_and_csp():
    store = EventStore()
    store.insert_many([
        Event(time.time(), "h", "sshd", "info", "ssh_other", "", "1.2.3.4", "msg", "<script>alert(1)</script>")
    ])
    app = create_app(store)
    client = app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("Content-Security-Policy") == "default-src 'self'"
    assert b"<script>alert(1)</script>" not in resp.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in resp.data
