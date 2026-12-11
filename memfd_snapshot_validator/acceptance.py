"""Aggregate acceptance runner: scenarios + SLO benchmark + real process lab.

Writes a single JSON report consumed by ``run_checks.sh`` and by reviewers.
Every requirement from the task boundary maps to named checks.
"""

from __future__ import annotations

import json
import os
import platform
import sys
import time
from pathlib import Path
from typing import Any

from . import memfd_core as core
from .benchmark import run_benchmark
from .process_lab import run_process_lab
from .scenarios import run_all_scenarios

REPORT_SCHEMA = "memfd-sealed-snapshot-acceptance/v1"


def _platform_info() -> dict[str, Any]:
    seals_ok = False
    seal_detail = ""
    try:
        fd = core.create_memfd("acceptance-probe", size=4096)
        core.write_all(fd, b"probe")
        seals = core.seal_snapshot(fd)
        seals_ok = bool(seals & core.SEAL_WRITE and seals & core.SEAL_SEAL)
        seal_detail = f"seals={seals:#x}"
        core.close_fd(fd)
    except Exception as exc:  # noqa: BLE001
        seal_detail = f"{type(exc).__name__}: {exc}"
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "kernel": os.uname().release,
        "cpu_count": os.cpu_count(),
        "memfd_sealing_available": seals_ok,
        "seal_probe": seal_detail,
    }


def run_acceptance(
    profile: str = "standard",
    output: str | os.PathLike[str] | None = None,
    *,
    run_lab: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    checks: list[dict[str, Any]] = []

    def add(group: str, name: str, passed: bool, detail: str = "",
            **evidence: Any) -> None:
        checks.append({
            "group": group, "name": name, "passed": bool(passed),
            "detail": detail, "evidence": evidence,
        })

    plat = _platform_info()
    add("environment", "linux memfd sealing + SCM_RIGHTS available",
        plat["memfd_sealing_available"], plat["seal_probe"], platform=plat)

    # ---- In-process invariant scenarios (real memfd + threads + model) ----
    scenario_results = run_all_scenarios(profile)
    scenario_check_count = 0
    for result in scenario_results:
        for check in result.checks:
            scenario_check_count += 1
            add(check.group, f"[{result.name}] {check.name}", check.passed,
                check.detail, **check.evidence)
    scenarios_passed = all(result.passed for result in scenario_results)
    add("scenarios",
        f"all {len(scenario_results)} scenario suites pass "
        f"({scenario_check_count} assertions)",
        scenarios_passed,
        "; ".join(f"{r.name}={'ok' if r.passed else 'FAIL'}"
                  for r in scenario_results))

    campaign = next(
        (r.metrics for r in scenario_results if r.name == "race-campaign"),
        {},
    )
    add("negative-control",
        "naive implementation reproduces all five failure classes",
        bool(campaign.get("naive_detected_all_classes")),
        f"kinds={campaign.get('naive_kinds')}")
    add("negative-control",
        "safe model has zero invariant violations across seeded campaign",
        campaign.get("safe_violation_count", 1) == 0,
        f"safe_violations={campaign.get('safe_violation_count')} "
        f"early_seals_rejected={campaign.get('safe_rejected_early_seals')}")

    # ---- SLO benchmark ---------------------------------------------------
    benchmark = run_benchmark(profile if profile in ("quick", "full") else "standard")
    add("slo-throughput",
        "secured cache read throughput >= 80% of raw baseline",
        benchmark["throughput_passed"],
        f"aggregate ratio={benchmark['throughput_ratio']} "
        f"gate>={benchmark['gates']['throughput_ratio_min']} "
        f"(baseline {benchmark['baseline']['aggregate_throughput_ops_s']:.0f} ops/s, "
        f"secured {benchmark['secured']['aggregate_throughput_ops_s']:.0f} ops/s)",
        ratio=benchmark["throughput_ratio"],
        gate=benchmark["gates"]["throughput_ratio_min"])
    add("slo-latency",
        "secured P99 read latency overhead <= 15%",
        benchmark["p99_passed"],
        f"median-round P99 ratio={benchmark['p99_ratio']} "
        f"aggregate P99 ratio={benchmark['aggregate_p99_ratio']} "
        f"gate<={benchmark['gates']['p99_ratio_max']}",
        p99_ratio=benchmark["p99_ratio"],
        aggregate_p99_ratio=benchmark["aggregate_p99_ratio"],
        gate=benchmark["gates"]["p99_ratio_max"])
    handoff = benchmark.get("handoff_verification", {})
    add("slo-handoff",
        "SCM_RIGHTS handoff + full envelope verification stays bounded",
        handoff.get("p99_ms", 1e9) <= 200.0,
        f"p50={handoff.get('p50_ms')}ms p99={handoff.get('p99_ms')}ms "
        f"max={handoff.get('max_ms')}ms",
        **handoff)

    # ---- Real multi-process lab -----------------------------------------
    lab = None
    if run_lab:
        lab_profile = "quick" if profile == "quick" else "standard"
        lab = run_process_lab(lab_profile)
        for check in lab.get("checks", []):
            add("kernel-lab", check["id"], check["passed"], check["detail"],
                **{k: v for k, v in check.get("evidence", {}).items()
                   if isinstance(v, (str, int, float, bool, type(None)))})
        add("kernel-lab", "real multi-process lab overall passed",
            lab.get("passed") is True,
            f"status={lab.get('status')} elapsed={lab.get('elapsed_seconds')}s "
            f"checks={len(lab.get('checks', []))} error={lab.get('error', '')}")

    passed_checks = sum(1 for check in checks if check["passed"])
    report = {
        "schema": REPORT_SCHEMA,
        "version": "1.0.0",
        "generated_at_unix_ms": int(time.time() * 1000),
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "profile": profile,
        "platform": plat,
        "passed": passed_checks == len(checks),
        "summary": {
            "total_checks": len(checks),
            "passed_checks": passed_checks,
            "failed_checks": len(checks) - passed_checks,
            "scenario_suites": len(scenario_results),
            "scenario_assertions": scenario_check_count,
            "naive_negative_control_detected": bool(
                campaign.get("naive_detected_all_classes")),
            "throughput_ratio": benchmark["throughput_ratio"],
            "p99_ratio": benchmark["p99_ratio"],
            "aggregate_p99_ratio": benchmark["aggregate_p99_ratio"],
            "throughput_gate": benchmark["gates"]["throughput_ratio_min"],
            "p99_gate": benchmark["gates"]["p99_ratio_max"],
            "process_lab_status": lab.get("status") if lab else "skipped",
        },
        "checks": checks,
        "scenarios": [result.as_dict() for result in scenario_results],
        "performance": benchmark,
        "process_lab": lab,
    }
    if output is not None:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
        tmp_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        os.replace(tmp_path, out_path)
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m memfd_snapshot_validator acceptance",
        description="Run all invariant, SLO and real-process acceptance checks",
    )
    parser.add_argument("--profile", choices=["quick", "standard", "full"],
                        default="standard")
    parser.add_argument("--quick", action="store_true",
                        help="short profile (fewer seeds/rounds, quick lab)")
    parser.add_argument("--output", default="artifacts/memfd-snapshot-acceptance-report.json")
    parser.add_argument("--no-lab", action="store_true",
                        help="skip the real multi-process lab")
    parser.add_argument("--strict", action="store_true",
                        help="exit non-zero if any check fails (default behavior)")
    args = parser.parse_args(argv)
    profile = "quick" if args.quick else args.profile
    report = run_acceptance(
        profile=profile, output=args.output, run_lab=not args.no_lab
    )
    summary = report["summary"]
    print(
        f"acceptance {'PASSED' if report['passed'] else 'FAILED'}: "
        f"{summary['passed_checks']}/{summary['total_checks']} checks; "
        f"throughput_ratio={summary['throughput_ratio']} "
        f"(gate>={summary['throughput_gate']}); "
        f"p99_ratio={summary['p99_ratio']} "
        f"(gate<={summary['p99_gate']}); "
        f"lab={summary['process_lab_status']}; "
        f"elapsed={report['elapsed_seconds']}s"
    )
    if args.output:
        print(f"report written to {args.output}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
