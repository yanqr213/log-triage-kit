"""CLI entry point for Log Triage Kit."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .engine import analyze, summarize_windows
from .parsers import parse_paths
from .reporters import explain_report, render_report
from .rules import default_rules, load_rules
from .utils import parse_window, severity_rank


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="log-triage-kit", description="Local-first log triage CLI.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan logs and produce a triage report.")
    _add_common_scan_arguments(scan_parser)

    summarize_parser = subparsers.add_parser("summarize", help="Produce time-window summaries only.")
    summarize_parser.add_argument("paths", nargs="+", help="Input files or directories.")
    summarize_parser.add_argument("--format", choices=["json", "markdown"], default="json")
    summarize_parser.add_argument("--output", help="Optional output file path.")
    summarize_parser.add_argument("--window", default="15m", help="Window size such as 5m, 15m, 1h.")
    summarize_parser.add_argument("--log-format", choices=["nginx", "app", "jsonl", "plain"], help="Force input log format.")

    explain_parser = subparsers.add_parser("explain", help="Explain a JSON report in human-readable form.")
    explain_parser.add_argument("report", help="Path to JSON report from scan.")
    explain_parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    explain_parser.add_argument("--output", help="Optional output file path.")

    init_parser = subparsers.add_parser("init-rules", help="Write a default rule template.")
    init_parser.add_argument("--output", default="log-triage-rules.json", help="Destination JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        records = parse_paths(args.paths, forced_format=args.log_format)
        report = analyze(records, load_rules(args.rules), window=args.window, top=args.top)
        output_text = render_report(report, args.format)
        _emit_output(output_text, args.output)
        return _evaluate_fail_condition(report, args.fail_on)

    if args.command == "summarize":
        records = parse_paths(args.paths, forced_format=args.log_format)
        windows = summarize_windows(records, parse_window(args.window))
        payload: dict[str, Any] = {
            "summary": {
                "record_count": len(records),
                "window_count": len(windows),
            },
            "findings": [],
            "windows": [asdict(item) for item in windows],
        }
        output_text = render_report(payload, args.format)
        _emit_output(output_text, args.output)
        return 0

    if args.command == "explain":
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        output_text = explain_report(report, args.format)
        _emit_output(output_text, args.output)
        return 0

    if args.command == "init-rules":
        Path(args.output).write_text(json.dumps(default_rules(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        sys.stdout.write(f"Wrote default rules to {args.output}\n")
        return 0

    parser.error("Unknown command")
    return 2


def _add_common_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="+", help="Input files or directories.")
    parser.add_argument("--rules", help="Path to rule configuration JSON.")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--fail-on", help="Failure condition such as severity:high or issue-count:3.")
    parser.add_argument("--window", default="15m", help="Window size such as 5m, 15m, 1h.")
    parser.add_argument("--top", type=int, default=5, help="Maximum evidence items per finding.")
    parser.add_argument("--log-format", choices=["nginx", "app", "jsonl", "plain"], help="Force input log format.")


def _emit_output(text: str, path: str | None) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _evaluate_fail_condition(report: dict[str, Any], condition: str | None) -> int:
    if not condition:
        return 0
    prefix, _, raw_value = condition.partition(":")
    if prefix == "severity":
        threshold = severity_rank(raw_value)
        matched = any(severity_rank(str(item.get("severity", ""))) >= threshold for item in report.get("findings", []))
        return 1 if matched else 0
    if prefix == "issue-count":
        try:
            threshold_count = int(raw_value)
        except ValueError:
            return 2
        return 1 if int(report.get("summary", {}).get("finding_count", 0)) >= threshold_count else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
