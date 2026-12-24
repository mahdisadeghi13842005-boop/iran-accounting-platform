#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

HELPER="scripts/wp4_1_guard_mutations.py"
RESULTS_DIR="$REPO_ROOT/TestResults/wp4-1-negative"
BACKUP_DIR="$(mktemp -d)"
ACTIVE_CASE=""

cleanup() {
  if [ -n "$ACTIVE_CASE" ]; then
    python3 "$HELPER" restore "$ACTIVE_CASE" "$REPO_ROOT" "$BACKUP_DIR" || true
    ACTIVE_CASE=""
  fi
  rm -rf "$BACKUP_DIR"
}
trap cleanup EXIT

mkdir -p "$RESULTS_DIR"

echo "=== STEP A: Clean Baseline Build & Architecture Tests ==="
dotnet build AccountantHub.slnx --configuration Release --nologo
dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj \
  --configuration Release --no-build --nologo --verbosity normal \
  --results-directory "$RESULTS_DIR" --logger "trx;LogFileName=baseline-clean.trx"

run_negative_case() {
  local case_id="$1"
  local trx_name="neg-${case_id}.trx"
  local trx_path="$RESULTS_DIR/$trx_name"
  local evidence_path="$RESULTS_DIR/evidence-${case_id}.json"

  rm -f "$trx_path" "$evidence_path"

  echo ""
  echo "=== NEGATIVE TEST: ${case_id} (Real-file mutation + Build=0 + Exact TRX Guard Verification) ==="
  ACTIVE_CASE="$case_id"
  python3 "$HELPER" apply "$case_id" "$REPO_ROOT" "$BACKUP_DIR"

  # 1. Build MUST succeed (exit 0) so a compile error can NEVER masquerade as a passing negative test
  if ! dotnet build AccountantHub.slnx --configuration Release --nologo; then
    echo "ERROR [${case_id}]: Mutated code failed to compile! Compile errors are NOT valid guard proofs." >&2
    python3 "$HELPER" restore "$case_id" "$REPO_ROOT" "$BACKUP_DIR"
    ACTIVE_CASE=""
    exit 1
  fi

  # 2. Architecture tests MUST fail (non-zero exit code)
  set +e
  dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj \
    --configuration Release --no-build --nologo --verbosity normal \
    --results-directory "$RESULTS_DIR" --logger "trx;LogFileName=${trx_name}"
  local test_exit=$?
  set -e

  # 3. Restore original files immediately and verify SHA-256 byte-for-byte identity
  python3 "$HELPER" restore "$case_id" "$REPO_ROOT" "$BACKUP_DIR"
  ACTIVE_CASE=""

  if [ "$test_exit" -eq 0 ]; then
    echo "ERROR [${case_id}]: Architecture test suite unexpectedly PASSED despite injected violation!" >&2
    exit 1
  fi

  # 4. Strictly verify TRX XML proves the EXACT expected Guard(s) failed with expected error tokens
  python3 "$HELPER" verify-trx "$case_id" "$trx_path" --exit-code "$test_exit" --evidence-out "$evidence_path"
}

run_negative_case "arch09"
run_negative_case "arch02"
run_negative_case "arch07"

echo ""
echo "=== STEP B: Post-Revert Clean Build & Full Architecture + Unit Verification ==="
dotnet build AccountantHub.slnx --configuration Release --nologo
dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj \
  --configuration Release --no-build --nologo --verbosity normal \
  --results-directory "$RESULTS_DIR" --logger "trx;LogFileName=post-revert-clean.trx"
dotnet test tests/AccountantHub.Tests.Unit/AccountantHub.Tests.Unit.csproj \
  --configuration Release --no-build --nologo --verbosity normal

if [ -d "$REPO_ROOT/.git" ]; then
  if [ -n "$(git status --porcelain -- src/ tests/)" ]; then
    echo "ERROR: Working tree under src/ or tests/ is not clean after revert!" >&2
    git status --short -- src/ tests/ >&2
    exit 1
  fi
fi

python3 "$HELPER" write-report \
  "$REPO_ROOT/TestResults/wp4-1-negative-verification-report.md" \
  "$RESULTS_DIR/evidence-arch09.json" \
  "$RESULTS_DIR/evidence-arch02.json" \
  "$RESULTS_DIR/evidence-arch07.json"

echo ""
echo "ALL WP 4.1 EXIT GATE CHECKS & REAL-FILE NEGATIVE GUARD PROOFS PASSED."
