#!/usr/bin/env bash
# Runs deterministic Rust trace generation via `arkhe-tla-trace` and validates
# 100% of real Rust transitions against formal/spec/{admit,decide,resume}.tla using TLC.
# Also verifies that deliberate mutations for each spec cause TLC to fail.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JAR="${TLA2TOOLS_JAR:-$HOME/.cache/arkhe-formal/tla2tools/tla2tools.jar}"
TRACE_DIR="${1:-/tmp/arkhe-tla-traces}"

if [ ! -f "$JAR" ]; then
  echo "error: tla2tools.jar not found at $JAR" >&2
  exit 1
fi

run_tlc() {
  local workdir="$1"
  local cfg="$2"
  local module="$3"
  local log="$4"
  (
    cd "$workdir"
    java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
      -workers auto \
      -metadir "/tmp/tlc-trace-metadir-${module}" \
      -config "$cfg" \
      "$module"
  ) > "$log" 2>&1
}

echo "=== 1. Generating real Rust execution traces ==="
rm -rf "$TRACE_DIR"
mkdir -p "$TRACE_DIR"
cp "$ROOT"/formal/spec/admit.tla "$ROOT"/formal/spec/decide.tla "$ROOT"/formal/spec/resume.tla "$TRACE_DIR/"
(cd "$ROOT" && cargo run --locked -p arkhe-tla-trace -- --out-dir "$TRACE_DIR")

echo "=== 2. Verifying real Rust traces with TLC (must PASS) ==="
for pair in "AdmitTrace.cfg:AdmitTrace.tla" "DecideTrace.cfg:DecideTrace.tla" "ResumeTrace.cfg:ResumeTrace.tla"; do
  cfg="${pair%%:*}"
  mod="${pair##*:}"
  log="$TRACE_DIR/${mod%.tla}.log"
  if ! run_tlc "$TRACE_DIR" "$cfg" "$mod" "$log"; then
    cat "$log"
    echo "FAIL: TLC rejected valid Rust trace $mod" >&2
    exit 1
  fi
  if ! grep -q "Model checking completed. No error has been found." "$log"; then
    cat "$log"
    echo "FAIL: TLC did not report clean completion for $mod" >&2
    exit 1
  fi
  echo "PASS: $mod verified against formal/spec"
done

echo "=== 3. Verifying deliberate mutations are rejected by TLC (must FAIL) ==="
for spec in admit decide resume; do
  mut_dir="$TRACE_DIR/mut-${spec}"
  rm -rf "$mut_dir"
  mkdir -p "$mut_dir"
  cp "$ROOT"/formal/spec/admit.tla "$ROOT"/formal/spec/decide.tla "$ROOT"/formal/spec/resume.tla "$mut_dir/"
  (cd "$ROOT" && cargo run --locked -p arkhe-tla-trace -- --out-dir "$mut_dir" --mutate "$spec")
  case "$spec" in
    admit)  cfg="AdmitTrace.cfg";  mod="AdmitTrace.tla" ;;
    decide) cfg="DecideTrace.cfg"; mod="DecideTrace.tla" ;;
    resume) cfg="ResumeTrace.cfg"; mod="ResumeTrace.tla" ;;
  esac
  log="$mut_dir/${mod%.tla}.log"
  if run_tlc "$mut_dir" "$cfg" "$mod" "$log"; then
    cat "$log"
    echo "FAIL: TLC accepted deliberate mutation for $spec!" >&2
    exit 1
  fi
  echo "PASS: TLC caught deliberate mutation for $spec"
done

echo "ALL TLA+ RUST TRACE CONFORMANCE AND MUTATION CHECKS PASSED"
