import unittest

from memfd_snapshot_validator.process_lab import run_process_lab


class ProcessLabTests(unittest.TestCase):
    def test_quick_process_lab_passes(self) -> None:
        report = run_process_lab("quick")
        self.assertEqual(report["status"], "passed",
                         msg=f"{report.get('error')}\n"
                             + "\n".join(c["detail"] for c in report["checks"]
                                         if not c["passed"]))
        self.assertTrue(report["passed"])
        ids = {c["id"] for c in report["checks"]}
        for required in (
            "producer seals memfd and sends FD via SCM_RIGHTS",
            "reused FD number aliases tenant B; envelope+ticket binding rejects stale A",
            "bare persisted FD number is invalid after process exit (EBADF)",
            "fresh process reuses persisted number 4 for tenant B; envelope exposes cross-tenant alias and safe binding validates B",
            "broker invalidation frame reaches worker in under 1 second",
        ):
            self.assertIn(required, ids)
        watch = report["drills"]["invalidation_watch"]
        self.assertLess(watch["propagation_ms"], 1000.0)
        reuse_restart = report["drills"]["restart_number_reuse"]
        self.assertTrue(reuse_restart["cross_tenant"])
        self.assertTrue(reuse_restart["number_reused"])


if __name__ == "__main__":
    unittest.main()
