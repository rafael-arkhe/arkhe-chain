#!/usr/bin/env bash
# Unified Catedral OS launcher script.
# Usage: ./scripts/run_cathedral.sh --profile <v86|v87|v98|v100|v145|v152|v280|v294|v304> [args...]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="v98"
PASS_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile|-p)
      PROFILE="$2"
      shift 2
      ;;
    --list-profiles)
      exec env PYTHONPATH="${PKG_DIR}${PYTHONPATH:+:${PYTHONPATH}}" python3 -m catedral_os --list-profiles
      ;;
    *)
      PASS_ARGS+=("$1")
      shift
      ;;
  esac
done

echo "================================================================="
echo "  CATEDRAL OS — Unified Launcher (profile: ${PROFILE})"
echo "================================================================="

exec env PYTHONPATH="${PKG_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
  python3 -m catedral_os --profile "${PROFILE}" "${PASS_ARGS[@]}"
