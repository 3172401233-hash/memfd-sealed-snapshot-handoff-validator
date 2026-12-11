import unittest

from memfd_snapshot_validator.benchmark import run_benchmark


class BenchmarkTests(unittest.TestCase):
    def test_standard_benchmark_meets_gates(self) -> None:
        report = run_benchmark("standard")
        self.assertGreaterEqual(report["throughput_ratio"],
                                report["gates"]["throughput_ratio_min"])
        self.assertLessEqual(report["p99_ratio"],
                             report["gates"]["p99_ratio_max"])
        self.assertTrue(report["throughput_passed"])
        self.assertTrue(report["p99_passed"])
        self.assertIn("rounds_detail", report)
        self.assertEqual(len(report["rounds_detail"]), report["workload"]["rounds"])
        self.assertLess(report["handoff_verification"]["p99_ms"], 200.0)


if __name__ == "__main__":
    unittest.main()
