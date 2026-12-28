#!/usr/bin/env bash
# Run every lab's vulnerable_* and fixed_* entry point and report PASS/FAIL.
#
# - Offline, pure Python 3 stdlib; no cloud, no deps, no network for the scripts it runs.
# - Each script runs from INSIDE its own lab directory so local helper imports
#   (governance.py, etc.) resolve.
# - A lab dir containing a `.skip_run_all` file is skipped (used for the server-based
#   `ssrf-metadata/` flagship, which starts long-running Flask servers + needs flask/requests;
#   exercise that one manually via its README / attack.sh).
# - Optional real-infra files (localstack_optional.py) are NOT matched here (they need LocalStack),
#   so this harness and CI stay green offline.
#
# Usage:  bash labs/run_all.sh
# Exit: 0 if all pass, 1 if any script errors (the CI gate).
set -u
cd "$(dirname "$0")"            # -> labs/

total=0; fail=0; skipped=0
for dir in */; do
  dir="${dir%/}"
  [ -d "$dir" ] || continue
  if [ -f "$dir/.skip_run_all" ]; then
    echo "SKIP  $dir/  (server-based / manual — see its README)"
    skipped=$((skipped+1)); continue
  fi
  shopt -s nullglob
  for f in "$dir"/vulnerable_*.py "$dir"/fixed_*.py; do
    base="$(basename "$f")"
    total=$((total+1))
    if (cd "$dir" && python3 "$base" >/dev/null 2>&1); then
      echo "PASS  $f"
    else
      echo "FAIL  $f"; fail=$((fail+1))
    fi
  done
  shopt -u nullglob
done

echo "---------------------------------------------"
echo "ran $total lab scripts across $(ls -d */ | wc -l | tr -d ' ') labs ($skipped skipped); failures: $fail"
[ "$fail" -eq 0 ] && { echo "ALL LABS OK"; exit 0; } || { echo "SOME LABS FAILED"; exit 1; }
