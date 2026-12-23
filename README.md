# mini-siem

Syslog collector, normalizer, SQLite event store, YAML rule engine, and search UI.

## Architecture

Receives RFC 3164 syslog datagrams over UDP, normalizes sshd and nginx events into an indexed SQLite schema, evaluates YAML sliding-window detection rules with alert cooldowns, dispatches sanitized webhook alerts, and serves an XSS-escaped Flask search interface.

## Usage & Verification

```bash
pytest -q tests/test_siem.py
```
