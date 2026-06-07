"""Rule engine for log triage analysis."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from dataclasses import asdict
from typing import Any

from .models import Finding, LogRecord, SummaryWindow
from .utils import parse_window


def analyze(records: list[LogRecord], rules: dict[str, dict[str, Any]], window: str = "15m", top: int = 5) -> dict[str, Any]:
    ordered_records = sorted(records, key=lambda item: item.timestamp or _far_past())
    findings: list[Finding] = []
    findings.extend(_detect_error_spike(ordered_records, rules.get("error_spike", {}), top=top))
    findings.extend(_detect_slow_requests(ordered_records, rules.get("slow_request", {}), top=top))
    findings.extend(_detect_status_anomaly(ordered_records, rules.get("status_code_anomaly", {}), top=top))
    findings.extend(_detect_duplicate_stack(ordered_records, rules.get("duplicate_stack", {}), top=top))
    findings.extend(_detect_suspicious_client(ordered_records, rules.get("suspicious_client", {}), top=top))
    windows = summarize_windows(ordered_records, parse_window(window), slow_threshold_ms=float(rules.get("slow_request", {}).get("threshold_ms", 1500)))
    return {
        "summary": build_summary(ordered_records, findings),
        "findings": [asdict(finding) for finding in findings],
        "windows": [asdict(window_item) for window_item in windows],
    }


def build_summary(records: list[LogRecord], findings: list[Finding]) -> dict[str, Any]:
    levels = Counter((record.level or "unknown").lower() for record in records)
    status_counter = Counter(str(record.status) for record in records if record.status is not None)
    sources = Counter(record.source for record in records)
    return {
        "record_count": len(records),
        "finding_count": len(findings),
        "levels": dict(levels),
        "status_codes": dict(status_counter),
        "sources": dict(sources),
    }


def summarize_windows(records: list[LogRecord], window_size: timedelta, slow_threshold_ms: float = 1500.0) -> list[SummaryWindow]:
    timed_records = sorted((record for record in records if record.timestamp is not None), key=lambda item: item.timestamp)
    if not timed_records:
        return []
    first = timed_records[0].timestamp
    assert first is not None
    buckets: dict[int, list[LogRecord]] = defaultdict(list)
    for record in timed_records:
        assert record.timestamp is not None
        delta = record.timestamp - first
        bucket_id = int(delta.total_seconds() // window_size.total_seconds())
        buckets[bucket_id].append(record)
    windows: list[SummaryWindow] = []
    for bucket_id in sorted(buckets):
        bucket_records = buckets[bucket_id]
        start = first + bucket_id * window_size
        end = start + window_size
        windows.append(
            SummaryWindow(
                start=start.isoformat(),
                end=end.isoformat(),
                total=len(bucket_records),
                errors=sum(1 for record in bucket_records if (record.level or "").lower() == "error"),
                warnings=sum(1 for record in bucket_records if (record.level or "").lower() in {"warn", "warning"}),
                slow_requests=sum(1 for record in bucket_records if (record.duration_ms or 0.0) >= slow_threshold_ms),
                status_4xx=sum(1 for record in bucket_records if record.status is not None and 400 <= record.status < 500),
                status_5xx=sum(1 for record in bucket_records if record.status is not None and record.status >= 500),
            )
        )
    return windows


def _detect_error_spike(records: list[LogRecord], config: dict[str, Any], top: int) -> list[Finding]:
    if not config.get("enabled", True):
        return []
    window_minutes = int(config.get("window_minutes", 15))
    errors = [record for record in records if (record.level or "").lower() == "error" and record.timestamp is not None]
    if len(errors) < int(config.get("min_events", 5)):
        return []
    base_threshold = max(1, len(errors) // max(1, len({record.timestamp.date() for record in errors})))
    triggered = len(errors) >= max(int(config.get("min_events", 5)), int(base_threshold * float(config.get("baseline_multiplier", 2.0))))
    if not triggered:
        return []
    sample = [
        _evidence(record)
        for record in errors[:top]
    ]
    return [
        Finding(
            rule="error_spike",
            severity=str(config.get("severity", "high")),
            title="错误激增",
            summary=f"在约 {window_minutes} 分钟范围内检测到 {len(errors)} 条错误日志。",
            evidence=sample,
            metrics={"error_count": len(errors), "window_minutes": window_minutes},
            recommendations=[
                "优先检查共同的服务、路径或依赖异常。",
                "对照最近发布、配置变更和上游可用性事件。",
            ],
        )
    ]


def _detect_slow_requests(records: list[LogRecord], config: dict[str, Any], top: int) -> list[Finding]:
    if not config.get("enabled", True):
        return []
    threshold_ms = float(config.get("threshold_ms", 1500))
    slow_records = [record for record in records if record.duration_ms is not None and record.duration_ms >= threshold_ms]
    if len(slow_records) < int(config.get("min_events", 3)):
        return []
    sample = sorted(slow_records, key=lambda item: item.duration_ms or 0.0, reverse=True)[:top]
    return [
        Finding(
            rule="slow_request",
            severity=str(config.get("severity", "medium")),
            title="慢请求",
            summary=f"检测到 {len(slow_records)} 条请求超过 {threshold_ms:.0f}ms。",
            evidence=[_evidence(record) for record in sample],
            metrics={"threshold_ms": threshold_ms, "count": len(slow_records)},
            recommendations=[
                "检查慢请求是否集中在特定路径、状态码或客户端。",
                "结合数据库、缓存和外部依赖延迟进一步定位。",
            ],
        )
    ]


def _detect_status_anomaly(records: list[LogRecord], config: dict[str, Any], top: int) -> list[Finding]:
    if not config.get("enabled", True):
        return []
    status_records = [record for record in records if record.status is not None]
    if len(status_records) < int(config.get("min_count", 5)):
        return []
    tracked_prefixes = tuple(str(item) for item in config.get("tracked_status_prefixes", ["4", "5"]))
    anomalous = [record for record in status_records if str(record.status).startswith(tracked_prefixes)]
    error_rate = len(anomalous) / len(status_records)
    if error_rate < float(config.get("error_rate_threshold", 0.3)):
        return []
    sample = Counter(str(record.status) for record in anomalous).most_common(top)
    evidence = [{"status": status, "count": count} for status, count in sample]
    return [
        Finding(
            rule="status_code_anomaly",
            severity=str(config.get("severity", "high")),
            title="状态码异常",
            summary=f"异常状态码占比 {error_rate:.1%}，高于阈值。",
            evidence=evidence,
            metrics={"error_rate": round(error_rate, 4), "total_status_records": len(status_records)},
            recommendations=[
                "确认 4xx 是否由异常流量触发，5xx 是否由服务故障引起。",
                "针对高频状态码回查对应路径和时间窗口。",
            ],
        )
    ]


def _detect_duplicate_stack(records: list[LogRecord], config: dict[str, Any], top: int) -> list[Finding]:
    if not config.get("enabled", True):
        return []
    min_occurrences = int(config.get("min_occurrences", 2))
    grouped: dict[str, list[LogRecord]] = defaultdict(list)
    for record in records:
        if record.stack_fingerprint:
            grouped[record.stack_fingerprint].append(record)
    duplicates = [(fingerprint, items) for fingerprint, items in grouped.items() if len(items) >= min_occurrences]
    if not duplicates:
        return []
    evidence: list[dict[str, Any]] = []
    for fingerprint, items in duplicates[:top]:
        evidence.append(
            {
                "fingerprint": fingerprint,
                "count": len(items),
                "examples": [_evidence(item) for item in items[:2]],
            }
        )
    return [
        Finding(
            rule="duplicate_stack",
            severity=str(config.get("severity", "medium")),
            title="重复堆栈",
            summary=f"检测到 {len(duplicates)} 组重复异常堆栈。",
            evidence=evidence,
            metrics={"groups": len(duplicates)},
            recommendations=[
                "优先处理重复出现的同类异常，通常代表系统性故障。",
                "为高频异常补充去重告警和更稳定的错误码。",
            ],
        )
    ]


def _detect_suspicious_client(records: list[LogRecord], config: dict[str, Any], top: int) -> list[Finding]:
    if not config.get("enabled", True):
        return []
    watchlist = set(str(item) for item in config.get("ip_watchlist", []))
    ua_patterns = [str(item).lower() for item in config.get("ua_patterns", [])]
    matched = []
    for record in records:
        ip_hit = record.ip in watchlist if record.ip else False
        ua_hit = any(pattern in (record.user_agent or "").lower() for pattern in ua_patterns)
        if ip_hit or ua_hit:
            matched.append(record)
    if not matched:
        return []
    counts = Counter(record.ip or record.user_agent or "unknown" for record in matched)
    evidence = []
    for key, _ in counts.most_common(top):
        items = [record for record in matched if (record.ip or record.user_agent or "unknown") == key][:2]
        evidence.append({"client": key, "examples": [_evidence(item) for item in items]})
    return [
        Finding(
            rule="suspicious_client",
            severity=str(config.get("severity", "medium")),
            title="可疑客户端",
            summary=f"检测到 {len(matched)} 条命中监控 IP 或 UA 模式的日志。",
            evidence=evidence,
            metrics={"count": len(matched)},
            recommendations=[
                "核查这些客户端是否属于预期探针、测试脚本或恶意扫描。",
                "必要时结合 WAF、反向代理和访问控制策略进一步拦截。",
            ],
        )
    ]


def _evidence(record: LogRecord) -> dict[str, Any]:
    return {
        "source": record.source,
        "line_number": record.line_number,
        "timestamp": record.timestamp.isoformat() if record.timestamp else None,
        "level": record.level,
        "message": record.message,
        "status": record.status,
        "duration_ms": record.duration_ms,
        "path": record.path,
        "ip": record.ip,
        "user_agent": record.user_agent,
    }


def _far_past():
    from datetime import UTC, datetime

    return datetime.min.replace(tzinfo=UTC)
