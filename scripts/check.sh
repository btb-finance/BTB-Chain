#!/usr/bin/env bash
# Check a checkout (or your fork) of BTB Chain end to end, in a few minutes:
#   1. the execution layer's tests pass,
#   2. a private 4-validator network starts on 127.0.0.1 and makes blocks,
#   3. every validator holds the same block at the same height (they agree).
# Then it stops the network and prints PASS or FAIL. Nothing leaves this machine.
#
#   scripts/check.sh [--chain-id N] [--no-tests] [--release]
#
# Uses ports 19545-19548 (RPC) and 19000-19003 (validators), so it does not clash with a
# network started by scripts/testnet-local.sh. See docs/FORK.md.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chain_id=7
tests=1
profile=debug
while [ $# -gt 0 ]; do
  case "$1" in
    --chain-id) chain_id="$2"; shift 2 ;;
    --no-tests) tests=0; shift ;;
    --release) profile=release; shift ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

validators=4
rpc_base=19545
p2p_base=19000
flag=""; [ "$profile" = release ] && flag="--release"
fail() { echo; echo "FAIL: $*"; exit 1; }

echo "== 1/3 tests (btb-chain)"
if [ "$tests" = 1 ]; then
  (cd "$root" && cargo test $flag -q -p btb-chain) || fail "tests failed"
else
  echo "skipped"
fi

echo "== 2/3 start $validators validators (chain id $chain_id)"
(cd "$root" && cargo build $flag -q -p btb-node) || fail "build failed"
bin="$root/target/$profile/btb-node"
dir="$(mktemp -d "${TMPDIR:-/tmp}/btb-check.XXXXXX")"
"$bin" init-testnet --validators "$validators" --dir "$dir" --chain-id "$chain_id" \
  --base-port "$p2p_base" --rpc-base-port "$rpc_base" >/dev/null

pids=()
cleanup() {
  trap - EXIT INT TERM
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
mkdir -p "$dir/logs"
for ((i = 0; i < validators; i++)); do
  "$bin" run --config "$dir/node$i/node.json" >"$dir/logs/node$i.log" 2>&1 &
  pids+=($!)
done

height() {
  curl -fsS "http://127.0.0.1:$1/status" 2>/dev/null | sed -n 's/.*"height":\([0-9]*\).*/\1/p' | head -1
}
target=20
h=0
for _ in $(seq 1 240); do
  h="$(height "$rpc_base" || true)"; h="${h:-0}"
  [ "$h" -ge "$target" ] && break
  sleep 0.5
done
[ "$h" -ge "$target" ] || fail "the chain stopped at height $h; logs in $dir/logs"
echo "height $h reached"

echo "== 3/3 validators agree"
block_hash() {
  curl -fsS -X POST "http://127.0.0.1:$1/" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"btb_getBlock\",\"params\":[$2]}" 2>/dev/null \
    | sed -n 's/.*"hash":"\([0-9a-f]*\)".*/\1/p' | head -1
}
want=""
for ((i = 0; i < validators; i++)); do
  got=""
  for _ in $(seq 1 40); do
    got="$(block_hash $((rpc_base + i)) "$target" || true)"
    [ -n "$got" ] && break
    sleep 0.25
  done
  [ -n "$got" ] || fail "validator $i has no block $target; logs in $dir/logs"
  echo "validator $i  block $target  ${got:0:16}..."
  if [ -z "$want" ]; then want="$got"; elif [ "$got" != "$want" ]; then fail "validators disagree at block $target"; fi
done

echo
tested="tests, "; [ "$tests" = 1 ] || tested=""
echo "PASS: ${tested}$validators validators made $h blocks on chain id $chain_id and agree on block $target."
