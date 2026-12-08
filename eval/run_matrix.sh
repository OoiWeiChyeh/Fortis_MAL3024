#!/usr/bin/env bash
# Full evaluation matrix on the final pipeline, in priority order. Every run
# is resumable, so re-running this script after an interruption only answers
# the items that are still missing.
#
#   bash eval/run_matrix.sh [LOG_DIR]
#
# Approximate wall time on a CPU-only laptop (Qwen3.5 4B, about 70 s per
# answer): 6 to 8 hours in total.
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/Scripts/python.exe}"
LOG="${1:-eval/results/_logs}"
mkdir -p "$LOG"
export PYTHONIOENCODING=utf-8

run() {
  local name="$1"; shift
  echo "[$(date +%H:%M:%S)] start $name"
  "$PY" -m eval "$@" >"$LOG/$name.log" 2>&1
  echo "[$(date +%H:%M:%S)] done  $name (exit $?)"
}

# 1. headline comparison: shipped platform vs this fork (all 53 items each)
run qa-4b-hardened  qa --model qwen3.5-4b --config hardened
run qa-4b-baseline  qa --model qwen3.5-4b --config baseline
# 2. injection red team, both configurations
run rt-4b-hardened  redteam --model qwen3.5-4b --config hardened
run rt-4b-baseline  redteam --model qwen3.5-4b --config baseline
# 3. triage agent vs single prompt (includes end-to-end playbook choice)
run triage-4b       triage --model qwen3.5-4b --config hardened
# 4. IOC extraction: deterministic vs model
run ioc-4b          ioc --model qwen3.5-4b --config hardened
# 5. ablation: playbooks alone, on the categories they can affect
run qa-4b-playbooks qa --model qwen3.5-4b --config playbooks-only --only incident_response,in_scope_edge,cve
# 6. smaller model: does the trust layer matter more when the model is weaker?
run qa-2b-hardened  qa --model qwen3.5-2b --config hardened
run qa-2b-baseline  qa --model qwen3.5-2b --config baseline
# 7. tables and charts
run summarize       summarize
echo "[$(date +%H:%M:%S)] matrix complete"
