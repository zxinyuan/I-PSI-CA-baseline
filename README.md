# gc2pc

A maliciously-secure two-party computation for private report matching,
built on [emp-agmpc](https://github.com/emp-toolkit/emp-agmpc)'s
authenticated-garbling implementation of Wang, Ranellucci, and Katz,
*Authenticated Garbling and Efficient Maliciously Secure Two-Party
Computation* (CCS 2017).

## The functionality

Two parties run one execution per report:

- **Server** (CMPC party 1) inputs its set `X`, an encrypted match history
  (ciphertexts of elements matched in previous executions), and the client's
  previously established key commitment.
- **Client** (CMPC party 2) inputs one element `y` and its secret key `sk`.

The circuit (`src/gen_circuit.cpp`) computes:

1. `match_set`  = `y` is a member of `X`.
2. `match_history` = `y` equals the decryption, under `sk`, of some entry in
   the match history.
3. `key_ok` = `sk`'s commitment matches the one the server has on file (or
   this is the client's first-ever execution, which establishes it instead).
4. `result` = `key_ok AND (match_set OR match_history)`.
5. A new match-history ciphertext of `y` (encrypted under `sk`), revealed
   only when `result` holds; a fixed-width dummy value otherwise, so its
   presence leaks nothing beyond `result` itself.
6. The commitment to persist: the newly computed one if `key_ok` held
   (establishing it on a first run, or reconfirming it), otherwise the
   previous one, unchanged -- a client that switches keys cannot overwrite
   its stored commitment.

**Only the server learns the output.** This isn't an extra masking trick we
added: `CMPC<2>::online()` structurally only ever writes a result into party
1's output buffer (see `emp-agmpc/mpc.h`) -- party 2's buffer is left
untouched. We assign server = party 1 and client = party 2 specifically to
get this for free.

**Why decrypt-then-compare instead of a lookup table:** the server holds the
ciphertexts but not `sk`, so only the circuit itself -- with the client's
secret key as a witness -- can recover the plaintexts to compare against
`y`. History entries are encrypted as `AES_Enc(sk, nonce) XOR element`
(a keystream, not a direct block cipher), so recovering them and creating
new ones both only ever need the AES *encryption* circuit, never a
decryption/inverse-cipher circuit.

Full field-by-field wire layout is documented in `src/circuit_params.h`.

### What this is not

This is a matching *primitive*, not a complete reporting system: it doesn't
specify how elements are chosen (e.g. content hashes computed upstream),
how the server distributes its set `X`, or how many organizations share one
history. It also does not implement the "genesis" bootstrap as a *separate*
registration protocol -- a client's first-ever execution simply passes with
`key_ok` forced true and establishes the commitment, which is adequate for
a baseline but worth hardening (e.g. rate-limiting first-time registration)
in a real deployment.

## Security model and caveats

- The 2PC itself inherits emp-agmpc's malicious security: a corrupted party
  (client or server) cannot cause the honest party to accept an incorrect
  output, beyond the usual selective-abort a corrupted party can always
  trigger by refusing to continue the protocol.
- The commitment `com = H(sk)` (`src/gen_circuit.cpp`'s `CommitKey`) feeds
  `sk` zero-padded to one 512-bit block through the Bristol-format SHA-256
  *compression* circuit shipped with emp-tool. **This is not standards-
  compliant SHA-256 padding** (no `1`-bit/length suffix) and must never be
  compared against an externally computed `SHA-256(sk)` -- it is a
  fixed, self-consistent commitment used only by this circuit, and it never
  needs to interoperate with anything outside it.
- Bit-endianness for how bytes map onto circuit input/output wires
  (`src/protocol_io.h`) is an internal convention of this repo alone; it
  has no need to match any external standard, only itself.
- `kSetSize`/`kHistorySize` (`src/circuit_params.h`) are compile-time
  capacities. Unused slots are filled with fresh random values every
  execution (never a fixed sentinel), so they cannot collide with a real
  element except with cryptographically negligible probability.
- The server admin tool / CLI, state file format, and networking defaults
  here are a reference harness for exercising the protocol, not a hardened
  production service (e.g. the state file is plaintext on disk, and the
  default network setup is unauthenticated TCP on localhost).

## Repository layout

```
src/circuit_params.h   Shared compile-time layout: element/key widths,
                        set/history sizes, input/output wire offsets.
src/gen_circuit.cpp    Describes the functionality with emp-tool's Bit/
                        Integer operators, records it to a Bristol file.
src/mpc_session.h      CMPC<2> setup/execute wrapper shared by both roles.
src/protocol_io.h/.cpp Hex/byte/bit conversions, server state file format,
                        client key file, CLI element normalization.
src/server_main.cpp    Server (party 1) executable.
src/client_main.cpp    Client (party 2) executable.
src/admin_main.cpp     Out-of-band management of the server's set X.
scripts/setup_deps.sh  Clones+builds+installs pinned emp-tool/emp-ot/
                        emp-agmpc into deps/local (no system/sudo installs).
scripts/build_circuit.sh  (re)generates build/circuits/gc2pc.txt.
tests/run_demo.sh      Two-process localhost regression covering every
                        branch of the circuit.
```

## Building

Requires Linux or macOS, an x86_64 CPU with AES-NI + RDSEED (or arm64 with
the crypto extensions), CMake, a C/C++11 toolchain, and OpenSSL development
headers (`libssl-dev` / `openssl-devel`).

```sh
git clone <this-repo> gc2pc && cd gc2pc
scripts/setup_deps.sh                                   # one-time
cmake -S . -B build -DCMAKE_PREFIX_PATH="$PWD/deps/local" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
scripts/build_circuit.sh                                 # writes build/circuits/gc2pc.txt
tests/run_demo.sh                                         # end-to-end sanity check
```

Or, for a fully pinned from-scratch reproduction: `docker build -t gc2pc .`
(runs the same steps, plus the demo, during the image build).

### Why these exact pins

`emp-tool`'s and `emp-ot`'s `main` branches are a from-scratch, API-
incompatible rewrite (different circuit-execution API, hard OpenSSL-3-only
requirement, different CMake floor). `emp-agmpc` has not migrated to it and
is written against the older API -- mixing `main` tool/ot with `emp-agmpc`
does not build. `scripts/setup_deps.sh` pins:

| Dependency | Ref | Commit |
|---|---|---|
| emp-tool  | tag `0.3.0` | `11093a7d2160e7e7a4dcae3ffd9e6935bf2b8c1c` |
| emp-ot    | tag `0.3.0` | `52b32c8371c09c1567e3d650c0f0adfbb229a270` |
| emp-agmpc | (master)    | `39fd6e2e0e8259afe03b1d48bcd6ae6e70095267` |

Do not bump these to "latest" without re-verifying the whole chain builds
*and* `tests/run_demo.sh` still passes -- see NOTICE.md for licenses.

### A correctness pitfall worth knowing if you modify this code

`CMPC<2>::online(bool* input, bool* output)` requires **every** party to
pass a full `n1 + n2`-bit `input` array (the server's `n1` wires first, then
the client's `n2` wires) -- not just the length of the bits that party owns.
Each party fills in only the segment it owns and must leave the other
party's segment as `false`; the protocol reconstructs each wire's true value
by XOR-ing every party's contribution together, so a non-owner supplying
anything other than `0` corrupts that wire. Passing an undersized or
wrongly-zeroed buffer doesn't fail loudly -- it reads/writes out of bounds
or silently produces wrong output (we hit both while building this). See
`kClientInputBase`/`kTotalInputBits` in `src/circuit_params.h` and how
`server_main.cpp`/`client_main.cpp` build their `in[]` arrays.

## Running

```sh
# Server: listens on <port>, keeps its state (set X, history, commitment) in <state-file>.
build/bin/gc2pc_server <port> build/circuits/gc2pc.txt <state-file>

# Client: reuses (or creates) a persistent key in <key-file>; <element> is
# either a 32-hex-char 128-bit token or an arbitrary string (SHA-256-hashed
# and truncated locally as a convenience -- never inside the 2PC).
build/bin/gc2pc_client <port> build/circuits/gc2pc.txt <key-file> <element>

# Server-side administration of the set X (outside the 2PC):
build/bin/gc2pc_admin <state-file> add-set <element>
build/bin/gc2pc_admin <state-file> show
```

Run the server first (it listens), then the client. See `tests/run_demo.sh`
for a complete scripted sequence (genesis run, a set match, a match found
only via decrypted history, a wrong-key rejection, and a true negative).

### Cross-host deployment

The default build only talks to `127.0.0.1`: `emp-agmpc/cmpc_config.h`
bakes party IP addresses in at *compile time* (`deps/local`'s installed
copy), not read from a runtime config file. To deploy server and client on
separate hosts, edit `IP[1]`/`IP[2]` in
`deps/local/include/emp-agmpc/cmpc_config.h` to the real addresses, then
re-run `cmake --install` for `emp-agmpc` (`deps/src/emp-agmpc/build`) and
rebuild this project against it.

## Regenerating the circuit

After changing `src/circuit_params.h` (e.g. `kSetSize`, `kHistorySize`, key
width) or `src/gen_circuit.cpp`'s logic, rebuild and re-run
`scripts/build_circuit.sh`. `mpc_session.h`'s `LoadCircuit` checks the
loaded file's `n1`/`n2`/`n3` against the compiled-in constants and refuses
to run on a stale circuit rather than silently misinterpreting it.

## Testing

`tests/run_demo.sh` runs the server and client as two local processes
through five rounds and asserts the server's printed `result`/`key_ok`
against expectations for: a genesis run, a server-set match, a
match-history-only match (after the set entry is removed), a wrong-key
rejection that leaves the stored commitment untouched, and a true negative.
