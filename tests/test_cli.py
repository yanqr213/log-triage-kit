from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from log_triage_kit.cli import main


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_LOGS = ROOT / "examples" / "logs"
EXAMPLE_RULES = ROOT / "examples" / "rules" / "default-rules.json"


class CliTests(unittest.TestCase):
    def test_init_rules_writes_file(self) -> None:
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            buffer = StringIO()
            with redirect_stdout(buffer):
                exit_code = main(["init-rules", "--output", str(output)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(output.exists())

    def test_scan_markdown(self) -> None:
        buffer = StringIO()
        with redirect_stdout(buffer):
            exit_code = main(
                [
                    "scan",
                    str(EXAMPLE_LOGS),
                    "--rules",
                    str(EXAMPLE_RULES),
                    "--format",
                    "markdown",
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertIn("# Log Triage Report", buffer.getvalue())

    def test_scan_fail_on_severity(self) -> None:
        exit_code = main(
            [
                "scan",
                str(EXAMPLE_LOGS),
                "--rules",
                str(EXAMPLE_RULES),
                "--format",
                "json",
                "--fail-on",
                "severity:high",
            ]
        )
        self.assertEqual(exit_code, 1)

    def test_explain_from_report_file(self) -> None:
        with TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            main(
                [
                    "scan",
                    str(EXAMPLE_LOGS),
                    "--rules",
                    str(EXAMPLE_RULES),
                    "--format",
                    "json",
                    "--output",
                    str(report_path),
                ]
            )
            buffer = StringIO()
            with redirect_stdout(buffer):
                exit_code = main(["explain", str(report_path), "--format", "markdown"])
            self.assertEqual(exit_code, 0)
            self.assertIn("# Log Triage Explanation", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
