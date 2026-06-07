from __future__ import annotations

from pathlib import Path
import unittest

from log_triage_kit.engine import analyze, summarize_windows
from log_triage_kit.parsers import parse_paths
from log_triage_kit.rules import load_rules
from log_triage_kit.utils import parse_window


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_LOGS = ROOT / "examples" / "logs"
EXAMPLE_RULES = ROOT / "examples" / "rules" / "default-rules.json"


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.records = parse_paths([str(EXAMPLE_LOGS)])
        self.rules = load_rules(str(EXAMPLE_RULES))

    def test_analyze_detects_multiple_findings(self) -> None:
        report = analyze(self.records, self.rules, window="15m", top=3)
        rule_names = {finding["rule"] for finding in report["findings"]}
        self.assertIn("slow_request", rule_names)
        self.assertIn("status_code_anomaly", rule_names)
        self.assertIn("duplicate_stack", rule_names)
        self.assertIn("suspicious_client", rule_names)

    def test_summarize_windows(self) -> None:
        windows = summarize_windows(self.records, parse_window("15m"), slow_threshold_ms=1200)
        self.assertGreaterEqual(len(windows), 1)
        self.assertGreaterEqual(windows[0].errors, 1)
        self.assertGreaterEqual(windows[0].slow_requests, 1)


if __name__ == "__main__":
    unittest.main()
