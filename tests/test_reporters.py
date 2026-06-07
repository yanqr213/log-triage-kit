from __future__ import annotations

from pathlib import Path
import unittest

from log_triage_kit.engine import analyze
from log_triage_kit.parsers import parse_paths
from log_triage_kit.reporters import explain_report, render_report
from log_triage_kit.rules import load_rules


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_LOGS = ROOT / "examples" / "logs"
EXAMPLE_RULES = ROOT / "examples" / "rules" / "default-rules.json"


class ReporterTests(unittest.TestCase):
    def setUp(self) -> None:
        records = parse_paths([str(EXAMPLE_LOGS)])
        rules = load_rules(str(EXAMPLE_RULES))
        self.report = analyze(records, rules)

    def test_render_json(self) -> None:
        output = render_report(self.report, "json")
        self.assertIn('"summary"', output)
        self.assertIn('"findings"', output)

    def test_render_markdown(self) -> None:
        output = render_report(self.report, "markdown")
        self.assertIn("# Log Triage Report", output)
        self.assertIn("## Findings", output)

    def test_explain_markdown(self) -> None:
        output = explain_report(self.report, "markdown")
        self.assertIn("# Log Triage Explanation", output)


if __name__ == "__main__":
    unittest.main()
