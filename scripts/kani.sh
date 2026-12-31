#!/usr/bin/env bash
# Prove properties of the real Rust code with Kani (docs/FORMAL.md).
#
#   scripts/kani.sh                 every proof, in parallel
#   scripts/kani.sh btb-vm          one crate
#
# Needs Kani: cargo install --locked kani-verifier --version 0.69.0 && cargo kani setup
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
cargo kani --version >/dev/null 2>&1 || {
  echo "Kani not found: cargo install --locked kani-verifier --version 0.69.0 && cargo kani setup" >&2
  exit 2
}

if [ $# -eq 0 ]; then set -- btb-codec btb-vm btb-chain btb-consensus btb-voucher; fi
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
if ! cargo kani "${@/#/-p}" -j --output-format terse >"$out" 2>&1; then
  cat "$out"
  echo "FAIL: a proof failed (or did not build)" >&2
  exit 1
fi
grep -E "Checking harness|Complete" "$out"
# An unsatisfied `cover` means a proof is about nothing. Kani only reports it.
if grep -E "[0-9]+ of [0-9]+ cover properties" "$out" | sed -E 's/.* ([0-9]+) of ([0-9]+) cover.*/\1 \2/' |
  awk '$1 != $2 { bad = 1 } END { exit !bad }'; then
  grep -E "Checking harness|cover properties" "$out"
  echo "FAIL: a cover is unreachable" >&2
  exit 1
fi
echo "PASS: all Kani proofs hold"
