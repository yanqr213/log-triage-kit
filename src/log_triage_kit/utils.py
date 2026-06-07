"""Utility helpers for parsing and formatting."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
import os
import re
from pathlib import Path


_WINDOW_RE = re.compile(r"^(?P<value>\d+)(?P<unit>[smhd])$")


def parse_timestamp(value: str) -> datetime | None:
    """Parse a small set of common timestamp formats."""

    value = value.strip()
    if not value:
        return None
    candidates = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
    ]
    for fmt in candidates:
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        except ValueError:
            continue
    return None


def parse_window(value: str) -> timedelta:
    match = _WINDOW_RE.match(value.strip())
    if not match:
        raise ValueError(f"Invalid window value: {value!r}")
    amount = int(match.group("value"))
    unit = match.group("unit")
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "m":
        return timedelta(minutes=amount)
    if unit == "h":
        return timedelta(hours=amount)
    return timedelta(days=amount)


def infer_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        return "jsonl"
    if "nginx" in path.name.lower():
        return "nginx"
    if suffix == ".log":
        if "access" in path.name.lower():
            return "nginx"
        if "app" in path.name.lower():
            return "app"
    return "plain"


def iter_input_files(paths: Iterable[str]) -> list[Path]:
    files: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            for root, _, names in os.walk(path):
                for name in sorted(names):
                    files.append(Path(root) / name)
        elif path.is_file():
            files.append(path)
    return sorted(files)


def severity_rank(value: str) -> int:
    order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    return order.get(value.lower(), 0)
