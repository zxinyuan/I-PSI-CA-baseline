#!/usr/bin/env bash
# Regenerates build/circuits/gc2pc.txt (+ its .meta sidecar) using the
# already-built gc2pc_gen_circuit tool. Run this after changing
# src/circuit_params.h or src/gen_circuit.cpp, or whenever you want a
# circuit for a different (variant, size) -- the shape check in
# mpc_session.h will catch a mismatched/stale circuit+meta pair otherwise.
#
# Usage: build_circuit.sh [build-dir] [set|bloom] [size] [history-size]
#   variant defaults to 'set', size defaults to 16, history-size defaults to 16.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${1:-$ROOT/build}"
VARIANT="${2:-set}"
SIZE="${3:-16}"
HISTORY_SIZE="${4:-16}"
PREFIX="${GC2PC_DEPS_PREFIX:-$ROOT/deps/local}"

GEN_BIN="$BUILD_DIR/bin/gc2pc_gen_circuit"
if [ ! -x "$GEN_BIN" ]; then
  echo "error: $GEN_BIN not found -- build the project first" >&2
  exit 1
fi

AES_CIRCUIT="$PREFIX/include/emp-tool/circuits/files/bristol_format/AES-non-expanded.txt"
SHA_CIRCUIT="$PREFIX/include/emp-tool/circuits/files/bristol_format/sha-256.txt"
OUT="$BUILD_DIR/circuits/gc2pc.txt"

mkdir -p "$BUILD_DIR/circuits"
"$GEN_BIN" "$AES_CIRCUIT" "$SHA_CIRCUIT" "$OUT" "$VARIANT" "$SIZE" "$HISTORY_SIZE"
