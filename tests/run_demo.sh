#!/usr/bin/env bash
# End-to-end regression/demo/benchmark: runs the server+client over
# localhost through a sequence of rounds exercising every branch of the
# circuit (genesis, a match via the server's primary set representation,
# match-history decrypt-and-compare, wrong-key rejection, and a true
# negative) for whichever server-set representation, size, and history
# capacity is requested, then reports total wall-clock latency and total
# network bytes exchanged across all rounds.
#
# Usage: run_demo.sh [--variant set|bloom] [--size N] [--history-size N] [--build-dir DIR]
#   --variant:      'set' (default) makes `size` the number of explicit
#                   server set elements; 'bloom' makes `size` the Bloom
#                   filter's bit width (rounded up to a power of two),
#                   initialized to ~50% fill density before the one test
#                   element is inserted for the positive-match rounds --
#                   per the "assume about half the filter is filled"
#                   baseline operating point.
#   --size:         server set/filter size (default 16).
#   --history-size: server match-history capacity (default 16).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build"
VARIANT="set"
SIZE=16
HISTORY_SIZE=16

while [ $# -gt 0 ]; do
  case "$1" in
    --variant) VARIANT="$2"; shift 2 ;;
    --size) SIZE="$2"; shift 2 ;;
    --history-size) HISTORY_SIZE="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

SERVER="$BUILD_DIR/bin/gc2pc_server"
CLIENT="$BUILD_DIR/bin/gc2pc_client"
ADMIN="$BUILD_DIR/bin/gc2pc_admin"

for f in "$SERVER" "$CLIENT" "$ADMIN"; do
  if [ ! -x "$f" ]; then
    echo "error: $f not found -- build the project first" >&2
    exit 1
  fi
done

echo "=== variant=$VARIANT size=$SIZE history_size=$HISTORY_SIZE ==="
bash "$ROOT/scripts/build_circuit.sh" "$BUILD_DIR" "$VARIANT" "$SIZE" "$HISTORY_SIZE"
CIRCUIT="$BUILD_DIR/circuits/gc2pc.txt"
ACTUAL_SIZE="$(grep '^size=' "$CIRCUIT.meta" | cut -d= -f2)"
ACTUAL_HISTORY_SIZE="$(grep '^history_size=' "$CIRCUIT.meta" | cut -d= -f2)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STATE="$WORK/state.txt"
KEY="$WORK/key.hex"
KEY_WRONG="$WORK/key_wrong.hex"
PORT_BASE=19200
PASS=0
FAIL=0
TOTAL_MS=0
TOTAL_COMM_BYTES=0

run_round() {
  local port="$1" keyfile="$2" element="$3" expect_result="$4" expect_key_ok="$5" desc="$6"
  local server_log="$WORK/server_$port.log"
  local client_log="$WORK/client_$port.log"

  "$SERVER" "$port" "$CIRCUIT" "$STATE" > "$server_log" 2>&1 &
  local server_pid=$!
  sleep 0.3 # let the server bind its listening socket; excluded from the measured latency below

  local start_ns end_ns
  start_ns="$(date +%s%N)"
  "$CLIENT" "$port" "$CIRCUIT" "$keyfile" "$element" > "$client_log" 2>&1
  wait "$server_pid"
  end_ns="$(date +%s%N)"
  TOTAL_MS=$((TOTAL_MS + (end_ns - start_ns) / 1000000))

  local server_line client_line
  server_line="$(grep '^result=' "$server_log" || true)"
  client_line="$(grep '^done ' "$client_log" || true)"
  local server_comm client_comm
  server_comm="$(echo "$server_line" | sed -n 's/.*comm_bytes=\([0-9]*\).*/\1/p')"
  client_comm="$(echo "$client_line" | sed -n 's/.*comm_bytes=\([0-9]*\).*/\1/p')"
  TOTAL_COMM_BYTES=$((TOTAL_COMM_BYTES + ${server_comm:-0} + ${client_comm:-0}))

  local got_result got_key_ok
  got_result="$(echo "$server_line" | sed -n 's/result=\([01]\).*/\1/p')"
  got_key_ok="$(echo "$server_line" | sed -n 's/.*key_ok=\([01]\).*/\1/p')"

  if [ "$got_result" = "$expect_result" ] && [ "$got_key_ok" = "$expect_key_ok" ]; then
    echo "PASS: $desc ($server_line)"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $desc -- expected result=$expect_result key_ok=$expect_key_ok, got: $server_line"
    FAIL=$((FAIL + 1))
  fi
}

ELEM_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ELEM_B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

"$ADMIN" "$STATE" init "$VARIANT" "$ACTUAL_SIZE" "$ACTUAL_HISTORY_SIZE" > /dev/null

run_round $((PORT_BASE + 0)) "$KEY" "$ELEM_A" 0 1 \
  "genesis run, element in neither set/filter nor history"

if [ "$VARIANT" = "set" ]; then
  "$ADMIN" "$STATE" add-set "$ELEM_A" > /dev/null
else
  "$ADMIN" "$STATE" randomize-bloom 0.5 > /dev/null
  "$ADMIN" "$STATE" add-bloom "$ELEM_A" > /dev/null
fi

run_round $((PORT_BASE + 1)) "$KEY" "$ELEM_A" 1 1 \
  "same key, element now in server's $VARIANT"

if [ "$VARIANT" = "set" ]; then
  # Remove the element from the set (its state-file line format is simple
  # enough for sed) to isolate the history-match path: the previous
  # round's match should have appended a history entry for it already.
  sed -i -e 's/^set_size=1$/set_size=0/' -e "/^${ELEM_A}\$/d" "$STATE"
else
  "$ADMIN" "$STATE" remove-bloom "$ELEM_A" > /dev/null
fi

run_round $((PORT_BASE + 2)) "$KEY" "$ELEM_A" 1 1 \
  "element removed from $VARIANT, still matches via decrypted history"

run_round $((PORT_BASE + 3)) "$KEY_WRONG" "$ELEM_A" 0 0 \
  "different key file, same element -- commitment check must reject"

run_round $((PORT_BASE + 4)) "$KEY" "$ELEM_B" 0 1 \
  "correct key, unrelated element -- no false positive"

echo
echo "$PASS passed, $FAIL failed"
echo "Total latency: ${TOTAL_MS} ms"
awk -v b="$TOTAL_COMM_BYTES" 'BEGIN { printf "Total communication: %.3f MB\n", b/1000000.0 }'
[ "$FAIL" -eq 0 ]
