#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== compileall =="
python3 -m compileall -q memfd_snapshot_validator tests

echo "== unit tests =="
python3 -m unittest discover -s tests -v

echo "== strict acceptance =="
mkdir -p artifacts
python3 -m memfd_snapshot_validator acceptance \
  --strict \
  --profile standard \
  --output artifacts/memfd-snapshot-acceptance-report.json

echo "== process lab report =="
python3 -m memfd_snapshot_validator lab \
  --profile standard \
  --output artifacts/memfd-process-lab-report.json

echo "== benchmark report =="
python3 -m memfd_snapshot_validator benchmark \
  --profile standard \
  --output artifacts/memfd-benchmark.json

echo "run_checks OK"
