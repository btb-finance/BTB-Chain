#!/usr/bin/env bash
# Check the Lean proofs (docs/FORMAL.md) and that formal/vectors.txt is what the models produce.
#
#   scripts/formal.sh            check everything, change nothing
#   scripts/formal.sh --write    also rewrite formal/vectors.txt
#
# Needs `lake` (https://lean-lang.org/install); the version is pinned in formal/lean-toolchain.
# Afterwards `cargo test -p btb-tests --test formal` compares the Rust code with the vectors.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../formal"
export PATH="$HOME/.elan/bin:$PATH"
command -v lake >/dev/null || { echo "lake not found: see https://lean-lang.org/install" >&2; exit 2; }

lake build
new="$(mktemp)"
trap 'rm -f "$new"' EXIT
.lake/build/bin/vectors >"$new"
if [ "${1:-}" = --write ]; then
  cat "$new" >vectors.txt
  echo "wrote formal/vectors.txt"
elif ! cmp -s "$new" vectors.txt; then
  echo "FAIL: formal/vectors.txt is stale; run scripts/formal.sh --write" >&2
  exit 1
fi
echo "PASS: all proofs check, vectors are current"
