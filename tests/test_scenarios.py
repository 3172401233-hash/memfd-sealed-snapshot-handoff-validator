import unittest

from memfd_snapshot_validator.scenarios import run_all_scenarios


class ScenarioSuiteTests(unittest.TestCase):
    def test_all_quick_scenarios_pass(self) -> None:
        results = run_all_scenarios("quick")
        self.assertEqual(len(results), 9)
        failed = [
            (result.name, [c for c in result.checks if not c.passed])
            for result in results
            if not result.passed
        ]
        self.assertEqual(failed, [])
        total = sum(len(r.checks) for r in results)
        self.assertGreaterEqual(total, 80)

    def test_standard_campaign_scenario_detects_negative_control(self) -> None:
        results = run_all_scenarios("quick")
        campaign = next(r for r in results if r.name == "race-campaign")
        self.assertTrue(campaign.passed)
        self.assertTrue(campaign.metrics["naive_detected_all_classes"])
        self.assertEqual(campaign.metrics["safe_violation_count"], 0)


if __name__ == "__main__":
    unittest.main()
