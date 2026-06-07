"""Data models used across parsing, rules, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class LogRecord:
    """Normalized log record extracted from any supported source."""

    source: str
    line_number: int
    raw: str
    timestamp: datetime | None = None
    level: str | None = None
    message: str = ""
    status: int | None = None
    duration_ms: float | None = None
    path: str | None = None
    ip: str | None = None
    user_agent: str | None = None
    stack_fingerprint: str | None = None
    stack: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Finding:
    """One detected issue produced by a rule."""

    rule: str
    severity: str
    title: str
    summary: str
    evidence: list[dict[str, Any]]
    metrics: dict[str, Any] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SummaryWindow:
    """Aggregated counts for one time window."""

    start: str
    end: str
    total: int
    errors: int
    warnings: int
    slow_requests: int
    status_4xx: int
    status_5xx: int
