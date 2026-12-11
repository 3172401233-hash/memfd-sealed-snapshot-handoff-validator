import json
import tempfile
import unittest
from pathlib import Path

from memfd_snapshot_validator.cli import main as cli_main
from memfd_snapshot_validator.acceptance import main as acceptance_main


class CliTests(unittest.TestCase):
    def test_campaign_command(self) -> None:
        self.assertEqual(cli_main(["campaign", "--seeds", "4"]), 0)

    def test_demo_command(self) -> None:
        self.assertEqual(cli_main(["demo", "--seeds", "4"]), 0)

    def test_acceptance_quick_no_lab_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.json")
            rc = acceptance_main(
                ["--quick", "--no-lab", "--output", output, "--strict"]
            )
            self.assertEqual(rc, 0)
            report = json.loads(Path(output).read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertGreater(report["summary"]["total_checks"], 80)
            self.assertGreaterEqual(report["summary"]["throughput_ratio"], 0.80)
            self.assertLessEqual(report["summary"]["p99_ratio"], 1.15)

    def test_unknown_command(self) -> None:
        self.assertEqual(cli_main(["nope"]), 2)


if __name__ == "__main__":
    unittest.main()
