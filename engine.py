"""YAML rule evaluation engine with column allowlisting and alert cooldown."""

import time
from pathlib import Path
import yaml
from store import ALLOWED_GROUP_COLUMNS, EventStore


class RuleEngine:
    def __init__(self, rules_path: str | Path) -> None:
        data = yaml.safe_load(Path(rules_path).read_text(encoding="utf-8")) or {}
        self.rules = data.get("rules", [])
        for rule in self.rules:
            col = rule.get("group_by", "")
            if col not in ALLOWED_GROUP_COLUMNS:
                raise ValueError(f"Rule '{rule.get('id')}' uses disallowed group_by column: {col}")
        self._last_alert: dict[tuple[str, str], float] = {}

    def evaluate(self, store: EventStore, now: float | None = None) -> list[dict]:
        ts = time.time() if now is None else now
        alerts: list[dict] = []
        for rule in self.rules:
            since = ts - float(rule["window_seconds"])
            group_col = rule["group_by"]
            matches = store.aggregate_window(
                event_type=rule["event_type"],
                group_col=group_col,
                since_ts=since,
                threshold=int(rule["threshold"]),
            )
            for key_val, count in matches:
                cd_key = (rule["id"], key_val)
                last_ts = self._last_alert.get(cd_key)
                if last_ts is not None and (ts - last_ts) < float(rule["cooldown_seconds"]):
                    continue
                self._last_alert[cd_key] = ts
                alerts.append({"rule": rule["id"], "key": key_val, "count": count})
        return alerts
