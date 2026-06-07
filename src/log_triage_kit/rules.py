"""Default rules and loading helpers."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any


DEFAULT_RULES: dict[str, dict[str, Any]] = {
    "error_spike": {
        "enabled": True,
        "window_minutes": 15,
        "min_events": 5,
        "baseline_multiplier": 2.0,
        "severity": "high",
    },
    "slow_request": {
        "enabled": True,
        "threshold_ms": 1500,
        "min_events": 3,
        "severity": "medium",
    },
    "status_code_anomaly": {
        "enabled": True,
        "min_count": 5,
        "error_rate_threshold": 0.3,
        "tracked_status_prefixes": ["4", "5"],
        "severity": "high",
    },
    "duplicate_stack": {
        "enabled": True,
        "min_occurrences": 2,
        "severity": "medium",
    },
    "suspicious_client": {
        "enabled": True,
        "ip_watchlist": [],
        "ua_patterns": ["sqlmap", "curl/", "python-requests", "Go-http-client"],
        "severity": "medium",
    },
}


def default_rules() -> dict[str, dict[str, Any]]:
    return deepcopy(DEFAULT_RULES)


def load_rules(path: str | None) -> dict[str, dict[str, Any]]:
    if path is None:
        return default_rules()
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    merged = default_rules()
    for key, value in raw.items():
        if isinstance(value, dict) and key in merged:
            merged[key].update(value)
        else:
            merged[key] = value
    return merged
