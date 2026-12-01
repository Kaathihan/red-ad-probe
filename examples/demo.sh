#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="/tmp/red-ad-probe-demo"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

.venv/bin/red-ad-probe init-sample --out "$OUT_DIR/tenant-posture.json"
.venv/bin/red-ad-probe probe-tenant \
  --input "$OUT_DIR/tenant-posture.json" \
  --md "$OUT_DIR/sample-probe-report.md" \
  --json "$OUT_DIR/sample-probe-report.json"

echo ""
echo "Demo outputs written to: $OUT_DIR"
