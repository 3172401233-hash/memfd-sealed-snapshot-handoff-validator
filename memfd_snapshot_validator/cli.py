"""Command line entry points for the memfd snapshot validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .acceptance import main as acceptance_main
from .benchmark import run_benchmark
from .process_lab import main as lab_main
from .simulation import run_campaign


def _write_json(path: str | None, payload: Any) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
        print(f"written {path}")
    else:
        print(text)


def cmd_benchmark(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="memfd-snapshot-validator benchmark")
    parser.add_argument("--profile", choices=["quick", "standard", "full"],
                        default="standard")
    parser.add_argument("--output", default="artifacts/memfd-snapshot-benchmark.json")
    args = parser.parse_args(argv)
    report = run_benchmark(args.profile)
    _write_json(args.output, report)
    print(f"benchmark {'PASSED' if report['passed'] else 'FAILED'}: "
          f"throughput_ratio={report['throughput_ratio']} p99_ratio={report['p99_ratio']}")
    return 0 if report["passed"] else 1


def cmd_campaign(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="memfd-snapshot-validator campaign")
    parser.add_argument("--seeds", type=int, default=32)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    report = run_campaign(args.seeds)
    data = report.as_dict()
    _write_json(args.output, data)
    ok = report.naive_detected_all_classes and not report.safe_violations
    print(f"campaign {'OK' if ok else 'BAD'}: naive_kinds={report.naive_kinds} "
          f"safe_violations={len(report.safe_violations)}")
    return 0 if ok else 1


def cmd_demo(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="memfd-snapshot-validator demo")
    parser.add_argument("--seeds", type=int, default=8)
    args = parser.parse_args(argv)
    report = run_campaign(args.seeds)
    print("Memfd sealed snapshot handoff - failure chain vs safe boundary")
    print(f"  seeds={report.seeds}")
    print("  naive failure classes reproduced:")
    for kind, count in sorted(report.naive_kinds.items()):
        print(f"    - {kind}: {count}")
    print(f"  safe violations: {len(report.safe_violations)}; "
          f"early seals rejected: {report.safe_rejected_early_seals}")
    print("  real process lab: run `python -m memfd_snapshot_validator lab`")
    return 0 if report.naive_detected_all_classes and not report.safe_violations else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        print("subcommands: acceptance | lab | benchmark | campaign | demo")
        return 0
    command, rest = argv[0], argv[1:]
    if command == "acceptance":
        return acceptance_main(rest)
    if command == "lab":
        return lab_main(rest)
    if command == "benchmark":
        return cmd_benchmark(rest)
    if command == "campaign":
        return cmd_campaign(rest)
    if command == "demo":
        return cmd_demo(rest)
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
