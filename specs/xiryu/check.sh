#!/usr/bin/env bash
# Re-run every xiryu check, mutation audit and proof under specs/xiryu.
# Exits nonzero if any result differs from the expected one recorded below.
# Needs `xiryu` (>= 0.3.2) on PATH. twin_terminates.xry can take ~5 minutes.
set -u
cd "$(dirname "$0")"
fail=0

# expect <dir> <file> <expected Result word> [extra check args...]
expect() {
  local dir=$1 file=$2 want=$3; shift 3
  local out got
  out=$(cd "$dir" && xiryu check "$@" "$file" 2>&1)
  got=$(printf '%s\n' "$out" | sed -n 's/^\[xiryu\] Result: \([A-Z]*\).*/\1/p' | tail -1)
  printf '%-40s expected %-10s got %-10s %s\n' "$dir/$file" "$want" "${got:-?}" \
    "$(printf '%s\n' "$out" | grep '^\[xiryu\] Detail:' | tail -1)"
  [ "$got" = "$want" ] || fail=1
}

# meta_expect <dir> <file> <depth> <space-separated actions whose mutant may survive>
# Every other mutant must be caught; the surviving set must match exactly.
meta_expect() {
  local dir=$1 file=$2 depth=$3 allowed=$4
  local out base survivors
  out=$(cd "$dir" && xiryu meta --depth "$depth" "$file" 2>&1)
  base=$(printf '%s\n' "$out" | sed -n 's/^\[meta\] Base spec: //p')
  survivors=$(printf '%s\n' "$out" | grep -E '^\[meta\] (WARN|UNDECIDED)' \
    | sed -n "s/.*action \([A-Za-z0-9_]*\):.*/\1/p" | sort | tr '\n' ' ')
  local want=""
  [ -n "$allowed" ] && want=$(printf '%s\n' $allowed | sort | tr '\n' ' ')
  printf '%-40s meta base=%s caught=%s survivors=[%s]\n' "$dir/$file" "$base" \
    "$(printf '%s\n' "$out" | grep -c 'PASS (caught)')" "$survivors"
  if [ "$base" != "VERIFIED" ] || [ "$survivors" != "$want" ]; then
    echo "    expected survivors=[$want]"; fail=1
  fi
}

prove_expect() {
  local file=$1 out
  out=$(cd proofs && xiryu prove "$file" 2>&1)
  printf '%-40s %s (%s QED)\n' "proofs/$file" "$(printf '%s\n' "$out" | tail -1)" \
    "$(printf '%s\n' "$out" | grep -c '^QED')"
  printf '%s\n' "$out" | grep -q '^VERIFIED (ALL THEOREMS QED)$' || fail=1
}

# ---- 1. Twin Core A/B ------------------------------------------------------------
expect twin twin_safety.xry VERIFIED
expect twin twin_no_brick_crash_only.xry VERIFIED
expect twin twin_terminates.xry VERIFIED
expect twin twin_no_brick.xry VIOLATION          # intentional: real gap T-1
expect twin twin_once_replay.xry VIOLATION       # intentional: design observation T-2
meta_expect twin twin_safety.xry 12 "start exit_sup launch_active judge_pending_rollback judge_active core_exit_zero core_exit_handoff core_exit_other core_exit_crash core_exit_term dec_handoff_follow rec_restart"
meta_expect twin twin_no_brick_crash_only.xry 12 "boot_ready"

# ---- 2. Linked slot admission / hot-swap ------------------------------------------
expect linked linked_admission.xry VERIFIED
meta_expect linked linked_admission.xry 8 "gate_run hs_unload"

# ---- 3. Evolution ledger vs Twin generations ---------------------------------------
expect ledger ledger_twin.xry VERIFIED
meta_expect ledger ledger_twin.xry 10 "tw_commit_a tw_commit_b tw_discard select_on_a select_off_a select_on_b select_off_b"

# ---- 4. Overlay install crash-safety -----------------------------------------------
expect overlay overlay_publish.xry VERIFIED
meta_expect overlay overlay_publish.xry 10 ""

# ---- 5./6. Dependent-type proofs ---------------------------------------------------
prove_expect chunking.xrytt
prove_expect code_base.xrytt

if [ "$fail" -ne 0 ]; then echo "check.sh: MISMATCH"; exit 1; fi
echo "check.sh: all results as expected"
