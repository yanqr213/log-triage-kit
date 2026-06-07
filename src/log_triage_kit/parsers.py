"""Parsers for nginx, app, JSONL, and plain text logs."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
import json
import re

from .models import LogRecord
from .utils import infer_format, parse_timestamp


NGINX_RE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)'
    r'\s+\S+"\s+(?P<status>\d{3})\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"\s+(?P<duration>\S+)'
)
APP_HEAD_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+(?P<level>[A-Z]+)\s+(?P<message>.*)$"
)
KV_RE = re.compile(r"(?P<key>[a-zA-Z_][a-zA-Z0-9_]*)=(?P<value>\S+)")
PLAIN_TS_RE = re.compile(r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<message>.*)$")
IP_RE = re.compile(r"\b(?:(?:\d{1,3})\.){3}\d{1,3}\b")
UA_HINT_RE = re.compile(r"\b(sqlmap/\S+|curl/\S+|python-requests/\S+|Go-http-client/\S+)\b", re.IGNORECASE)


def parse_paths(paths: Iterable[str], forced_format: str | None = None) -> list[LogRecord]:
    records: list[LogRecord] = []
    for input_path in paths:
        path = Path(input_path)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    records.extend(parse_file(child, forced_format=forced_format))
        elif path.is_file():
            records.extend(parse_file(path, forced_format=forced_format))
    return records


def parse_file(path: Path, forced_format: str | None = None) -> list[LogRecord]:
    log_format = forced_format or infer_format(path)
    text = path.read_text(encoding="utf-8")
    if log_format == "nginx":
        return list(parse_nginx(path.name, text))
    if log_format == "jsonl":
        return list(parse_jsonl(path.name, text))
    if log_format == "app":
        return list(parse_app(path.name, text))
    return list(parse_plain(path.name, text))


def parse_nginx(source: str, text: str) -> Iterable[LogRecord]:
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = NGINX_RE.match(line.strip())
        if not match:
            continue
        duration_raw = match.group("duration")
        duration_ms = None if duration_raw == "-" else float(duration_raw) * 1000.0
        message = f'{match.group("method")} {match.group("path")} -> {match.group("status")}'
        yield LogRecord(
            source=source,
            line_number=line_number,
            raw=line,
            timestamp=parse_timestamp(match.group("timestamp")),
            level=_level_from_status(int(match.group("status"))),
            message=message,
            status=int(match.group("status")),
            duration_ms=duration_ms,
            path=match.group("path"),
            ip=match.group("ip"),
            user_agent=match.group("ua"),
            fields={"method": match.group("method")},
        )


def parse_jsonl(source: str, text: str) -> Iterable[LogRecord]:
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        payload = json.loads(line)
        yield LogRecord(
            source=source,
            line_number=line_number,
            raw=line,
            timestamp=parse_timestamp(str(payload.get("timestamp", ""))),
            level=str(payload.get("level", "")).lower() or None,
            message=str(payload.get("message", "")),
            status=_maybe_int(payload.get("status")),
            duration_ms=_maybe_float(payload.get("duration_ms")),
            path=payload.get("path"),
            ip=payload.get("ip"),
            user_agent=payload.get("user_agent"),
            fields={k: v for k, v in payload.items() if k not in {"timestamp", "level", "message", "status", "duration_ms", "path", "ip", "user_agent"}},
        )


def parse_app(source: str, text: str) -> Iterable[LogRecord]:
    lines = text.splitlines()
    index = 0
    line_number = 0
    while index < len(lines):
        line = lines[index]
        line_number = index + 1
        match = APP_HEAD_RE.match(line)
        if not match:
            index += 1
            continue
        stack_lines: list[str] = []
        index += 1
        while index < len(lines) and not APP_HEAD_RE.match(lines[index]):
            stack_lines.append(lines[index])
            index += 1
        kv_pairs = {m.group("key"): m.group("value") for m in KV_RE.finditer(match.group("message"))}
        level = match.group("level").lower()
        stack = "\n".join(stack_lines).strip() or None
        yield LogRecord(
            source=source,
            line_number=line_number,
            raw=line if not stack else line + "\n" + "\n".join(stack_lines),
            timestamp=parse_timestamp(match.group("timestamp")),
            level=level,
            message=match.group("message"),
            status=_maybe_int(kv_pairs.get("status")),
            duration_ms=_maybe_float(kv_pairs.get("duration_ms")),
            path=kv_pairs.get("path"),
            ip=kv_pairs.get("ip"),
            user_agent=kv_pairs.get("user_agent"),
            stack_fingerprint=stack.splitlines()[-1] if stack else None,
            stack=stack,
            fields=kv_pairs,
        )


def parse_plain(source: str, text: str) -> Iterable[LogRecord]:
    for line_number, line in enumerate(text.splitlines(), start=1):
        record = LogRecord(source=source, line_number=line_number, raw=line, message=line)
        timestamp = None
        plain_match = PLAIN_TS_RE.match(line)
        if plain_match:
            timestamp = parse_timestamp(plain_match.group("timestamp"))
            record.message = plain_match.group("message")
        record.timestamp = timestamp
        lowered = record.message.lower()
        if "error" in lowered or "exception" in lowered or "timeout" in lowered:
            record.level = "error"
        elif "warn" in lowered or "suspicious" in lowered:
            record.level = "warn"
        ip_match = IP_RE.search(record.message)
        if ip_match:
            record.ip = ip_match.group(0)
        ua_match = UA_HINT_RE.search(record.message)
        if ua_match:
            record.user_agent = ua_match.group(0)
        yield record


def _level_from_status(status: int) -> str:
    if status >= 500:
        return "error"
    if status >= 400:
        return "warn"
    return "info"


def _maybe_int(value: object) -> int | None:
    if value in (None, ""):
        return None
    return int(value)


def _maybe_float(value: object) -> float | None:
    if value in (None, ""):
        return None
    return float(value)
