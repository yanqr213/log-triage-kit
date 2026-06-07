from __future__ import annotations

from pathlib import Path
import unittest

from log_triage_kit.parsers import parse_file


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "logs"


class ParserTests(unittest.TestCase):
    def test_parse_nginx(self) -> None:
        records = parse_file(EXAMPLES / "nginx-access.log")
        self.assertEqual(len(records), 6)
        self.assertEqual(records[1].status, 502)
        self.assertAlmostEqual(records[1].duration_ms or 0.0, 1902.0)

    def test_parse_app_extracts_stack(self) -> None:
        records = parse_file(EXAMPLES / "app.log")
        error_records = [record for record in records if record.level == "error"]
        self.assertEqual(len(error_records), 2)
        self.assertTrue(error_records[0].stack)
        self.assertIn("gateway timeout", error_records[0].stack_fingerprint or "")

    def test_parse_jsonl(self) -> None:
        records = parse_file(EXAMPLES / "events.jsonl")
        self.assertEqual(len(records), 3)
        self.assertEqual(records[1].level, "error")
        self.assertEqual(records[1].ip, "198.51.100.30")

    def test_parse_plain(self) -> None:
        records = parse_file(EXAMPLES / "plain.log")
        self.assertEqual(len(records), 3)
        self.assertEqual(records[1].level, "error")
        self.assertEqual(records[2].user_agent.lower(), "sqlmap/1.7")


if __name__ == "__main__":
    unittest.main()
