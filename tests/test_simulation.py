import unittest

from memfd_snapshot_validator.simulation import (
    PAGE_COUNT,
    run_campaign,
    _attack_naive,
    _attack_safe,
)


class SimulationCampaignTests(unittest.TestCase):
    def test_naive_reproduces_all_failure_classes(self) -> None:
        system = _attack_naive(0)
        kinds = {v.kind for v in system.violations}
        required = {
            "partial-read-mixed-pages",
            "fd-number-reuse-cross-tenant",
            "restart-recovered-wrong-tenant",
            "late-release-closes-in-use",
            "stale-version-writeback",
        }
        self.assertTrue(required.issubset(kinds), f"missing: {required - kinds}")

    def test_safe_attack_has_no_violations(self) -> None:
        system = _attack_safe(0)
        self.assertEqual(system.violations, [])
        self.assertGreaterEqual(system.rejected, 1)

    def test_campaign_across_seeds(self) -> None:
        report = run_campaign(seeds=16)
        self.assertTrue(report.naive_detected_all_classes)
        self.assertEqual(len(report.safe_violations), 0)
        self.assertEqual(len(report.naive_violations), 5 * 16)
        self.assertEqual(report.safe_rejected_early_seals, 16)
        self.assertEqual(PAGE_COUNT, 8)


if __name__ == "__main__":
    unittest.main()
