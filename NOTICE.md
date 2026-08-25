# Third-party dependencies

This repository's own code (`src/`, `scripts/`, `tests/`, build files) is
MIT-licensed (see `LICENSE`). It is not built to be vendored: `scripts/setup_deps.sh`
downloads and builds the following dependencies into `deps/`, which is not
committed to this repository.

| Dependency | Repository | Pinned version | License |
|---|---|---|---|
| emp-tool  | https://github.com/emp-toolkit/emp-tool  | tag `0.3.0` (commit `11093a7d2160e7e7a4dcae3ffd9e6935bf2b8c1c`) | Apache-2.0 |
| emp-ot    | https://github.com/emp-toolkit/emp-ot    | tag `0.3.0` (commit `52b32c8371c09c1567e3d650c0f0adfbb229a270`) | Apache-2.0 |
| emp-agmpc | https://github.com/emp-toolkit/emp-agmpc | commit `39fd6e2e0e8259afe03b1d48bcd6ae6e70095267` | MIT (the `LICENSE` file's body is standard MIT text with an added sentence about further applications, which trips some automated SPDX license detectors into flagging it as non-standard) |

See README.md ("Why these exact pins") for why these specific versions are
required rather than each project's current default branch.
