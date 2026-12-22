#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="."
REPORT_PATH=".artifacts/quality/repository-hygiene.json"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --report)
      REPORT_PATH="$2"
      shift 2
      ;;
    *)
      TARGET_DIR="$1"
      shift
      ;;
  esac
done

# 1. Verify Node.js >= 18
if ! command -v node >/dev/null 2>&1; then
  echo "[hygiene] FAIL: Node.js >= 18 is required." >&2
  exit 1
fi

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [[ "$NODE_MAJOR" -lt 18 ]]; then
  echo "[hygiene] FAIL: Node.js >= 18 required (found v${NODE_MAJOR})." >&2
  exit 1
fi

# 2. Enforce full Git history prerequisite (Q1.7)
if [[ "$(git -C "$TARGET_DIR" rev-parse --is-shallow-repository 2>/dev/null || echo true)" == "true" ]]; then
  echo "[hygiene] FAIL: Shallow clone detected. Full Git history is required." >&2
  exit 1
fi

mkdir -p "$(dirname "$REPORT_PATH")"
STDERR_PATH="${REPORT_PATH%.json}.stderr.log"

# 3. Run pinned analyzer (0.2.0) capturing stdout JSON and stderr separately
if ! npx --yes is-this-vibecoded@0.2.0 "$TARGET_DIR" --json >"$REPORT_PATH" 2>"$STDERR_PATH"; then
  echo "[hygiene] FAIL: Analyzer execution failed. See $STDERR_PATH" >&2
  exit 1
fi

# 4. Fail-closed JSON & threshold validation (risk_level == "low", int score 0..49)
node -e '
const fs = require("fs");
const reportPath = process.argv[1];
let data;
try {
  data = JSON.parse(fs.readFileSync(reportPath, "utf8"));
} catch (err) {
  console.error(`[hygiene] FAIL: Invalid JSON in ${reportPath}: ${err.message}`);
  process.exit(1);
}

const risk = data.risk_level;
const score = data.confidence_score;

if (typeof risk !== "string" || !Number.isInteger(score)) {
  console.error(`[hygiene] FAIL: Malformed report fields (risk_level=${risk}, confidence_score=${score}).`);
  process.exit(1);
}

if (risk !== "low" || score < 0 || score > 49) {
  console.error(`[hygiene] FAIL: risk_level="${risk}", confidence_score=${score} (required: "low" and 0..49).`);
  process.exit(1);
}

console.log(`[hygiene] PASS: risk_level="${risk}", confidence_score=${score}/100`);
' "$REPORT_PATH"
