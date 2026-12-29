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

# 4. Fail-closed JSON & threshold validation (Q1.7 policy: code_score < 50 & metadata_score < 50; commit_score ignored)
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

const breakdown = data.breakdown || {};
const codeScore = breakdown.code_score;
const metadataScore = breakdown.metadata_score;
const findings = Array.isArray(data.findings) ? data.findings : [];

if (!Number.isInteger(codeScore) || !Number.isInteger(metadataScore)) {
  console.error(`[hygiene] FAIL: Malformed breakdown scores (code_score=${codeScore}, metadata_score=${metadataScore}).`);
  process.exit(1);
}

if (codeScore >= 50) {
  console.error(`[hygiene] FAIL: code_score=${codeScore} (required: < 50).`);
  process.exit(1);
}

const hasNewRepoAgeFinding = findings.some(
  (f) => f && f.category === "metadata" && typeof f.message === "string" && /Very new repository/i.test(f.message)
);

if (metadataScore >= 50) {
  if (hasNewRepoAgeFinding) {
    console.warn(`[hygiene] WARN: metadata_score=${metadataScore} (>= 50) inflated by < 7-day repository age; warning-only per updated Q1.7 policy.`);
  } else {
    console.error(`[hygiene] FAIL: metadata_score=${metadataScore} (required: < 50).`);
    process.exit(1);
  }
}

console.log(`[hygiene] PASS: code_score=${codeScore}/100, metadata_score=${metadataScore}/100 (commit_score=${breakdown.commit_score ?? "n/a"} ignored)`);
' "$REPORT_PATH"
