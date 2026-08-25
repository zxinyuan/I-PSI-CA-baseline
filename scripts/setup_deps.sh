#!/usr/bin/env bash
# Clones and builds emp-tool, emp-ot, and emp-agmpc at exact pinned versions
# into deps/src, and installs them into a *local* prefix (deps/local) --
# never touching the system or requiring sudo -- so this repo is
# reproducible from a fresh clone with just this one script.
#
# Pinned versions (see README.md "Why these exact pins" for the reasoning):
#   emp-tool  tag 0.3.0   (commit 11093a7d2160e7e7a4dcae3ffd9e6935bf2b8c1c)
#   emp-ot    tag 0.3.0   (commit 52b32c8371c09c1567e3d650c0f0adfbb229a270)
#   emp-agmpc commit      39fd6e2e0e8259afe03b1d48bcd6ae6e70095267
#
# emp-tool/emp-ot's `main` branches are an incompatible from-scratch rewrite
# (different API, hard OpenSSL-3-only requirement); emp-agmpc has not
# migrated to it, so mixing `main` tool/ot with agmpc does not build. Do not
# "helpfully" update these to the latest tags/branches without re-verifying
# the whole chain still builds and this repo's circuit still runs correctly.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/deps/src"
PREFIX="$ROOT/deps/local"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

EMP_TOOL_REPO="https://github.com/emp-toolkit/emp-tool.git"
EMP_TOOL_REF="0.3.0"
EMP_OT_REPO="https://github.com/emp-toolkit/emp-ot.git"
EMP_OT_REF="0.3.0"
EMP_AGMPC_REPO="https://github.com/emp-toolkit/emp-agmpc.git"
EMP_AGMPC_REF="39fd6e2e0e8259afe03b1d48bcd6ae6e70095267"

mkdir -p "$SRC" "$PREFIX"

clone_pinned() {
  local repo="$1" ref="$2" dir="$3"
  if [ -d "$dir/.git" ]; then
    echo "== $dir already cloned, fetching $ref =="
    git -C "$dir" fetch --quiet --tags origin
  else
    echo "== cloning $repo =="
    git clone --quiet "$repo" "$dir"
  fi
  git -C "$dir" checkout --quiet "$ref"
  echo "   -> $(git -C "$dir" rev-parse HEAD)"
}

build_install() {
  local dir="$1"
  echo "== building $dir =="
  rm -rf "$dir/build"
  cmake -S "$dir" -B "$dir/build" \
    -DCMAKE_PREFIX_PATH="$PREFIX" \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_BUILD_TYPE=Release
  cmake --build "$dir/build" -j"$JOBS"
  cmake --install "$dir/build"
}

clone_pinned "$EMP_TOOL_REPO" "$EMP_TOOL_REF" "$SRC/emp-tool"
build_install "$SRC/emp-tool"

clone_pinned "$EMP_OT_REPO" "$EMP_OT_REF" "$SRC/emp-ot"
build_install "$SRC/emp-ot"

clone_pinned "$EMP_AGMPC_REPO" "$EMP_AGMPC_REF" "$SRC/emp-agmpc"
build_install "$SRC/emp-agmpc"

echo
echo "All dependencies installed under $PREFIX"
echo "Now run: cmake -S . -B build -DCMAKE_PREFIX_PATH=$PREFIX && cmake --build build -j$JOBS"
