# gc2pc

A maliciously-secure two-party computation for private report matching,
built on [emp-agmpc](https://github.com/emp-toolkit/emp-agmpc)'s
authenticated-garbling implementation of Wang, Ranellucci, and Katz,
*Authenticated Garbling and Efficient Maliciously Secure Two-Party
Computation* (CCS 2017).

## The functionality

Two parties run one execution per report:

- **Server** (CMPC party 1) inputs its set `X` (or a Bloom filter of it --
  see "Two set-representation variants" below), an encrypted match history
  (ciphertexts of elements matched in previous executions), and the client's
  previously established key commitment.
- **Client** (CMPC party 2) inputs one element `y` and its secret key `sk`.

The circuit (`src/gen_circuit.cpp`) computes:

1. `match_set`  = `y` is a member of `X` (or tests positive against the
   Bloom filter, depending on variant).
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

### Two set-representation variants

`gc2pc_gen_circuit` takes a `<set|bloom> <size>` variant/size pair and
builds a circuit for exactly that shape -- this is the thing to sweep over
to compare the two representations' cost as a function of size:

- **`set`**: `X` is `size` explicit `kElementBits`-wide private elements;
  membership is `size` equality checks OR-ed together (`O(size)` gates,
  each fairly cheap).
- **`bloom`**: `X` is a `size`-bit private Bloom filter (`size` is rounded
  up to a power of two if needed). Membership derives `kBloomHashCount`
  (10) indices from `y` via a SplitMix64-style mix of its low 64 bits (see
  `SplitMix64FinalizerCircuit` in `gen_circuit.cpp`, mirrored host-side in
  `protocol_io.h`'s `BloomIndices`/`SplitMix64Finalizer` for
  `gc2pc_admin add-bloom`'s real insert), then obliviously looks up each
  index with a one-hot OR-of-ANDs decoder (`BloomLookup`) and ANDs the
  results. This is `O(kBloomHashCount * size * log2(size))` gates --
  deliberately the simplest correct oblivious-lookup construction (not a
  gate-optimized select/mux tree), consistent with this repo's role as a
  reference baseline rather than an optimized implementation. A non-crypto
  mixing function is used deliberately: real Bloom filters standardly use
  fast non-cryptographic hashes for index selection, not something like
  SHA-256, since the index distribution isn't a hardness assumption
  anything relies on.
- `gc2pc_admin`'s `add-set`/`add-bloom` only affect the variant the state
  file was `init`ialized with; `randomize-bloom <density>` fills a fresh
  Bloom filter to a given bit density (the end-to-end test uses 0.5, i.e.
  "about half the filter is filled") before inserting the one element the
  demo needs to test positive.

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
- Both the server's set/filter size *and* its match-history capacity are
  *runtime* parameters (passed to `gc2pc_gen_circuit`, recorded in the
  circuit's `.meta` sidecar, and echoed into the state file so
  `gc2pc_server`/`gc2pc_admin` can validate a state file matches whatever
  circuit it's paired with). In the `set` variant, unused set slots are
  filled with fresh random values every execution (never a fixed
  sentinel), so they cannot collide with a real element except with
  cryptographically negligible probability -- the same is true of unused
  match-history slots in both variants. The `bloom` variant has no "unused
  slot" concept for its primary representation: every filter bit is
  meaningful server state.
- A Bloom filter is a probabilistic data structure: at the ~50% fill
  density this repo's end-to-end test uses, an *unrelated* element has an
  expected `0.5^kBloomHashCount` (~0.1%) chance of a false positive. That
  is normal, correct Bloom-filter behavior, not a bug in this
  implementation -- see "Two set-representation variants" above.
- The server admin tool / CLI, state file format, and networking defaults
  here are a reference harness for exercising the protocol, not a hardened
  production service (e.g. the state file is plaintext on disk, and the
  default network setup is unauthenticated TCP on localhost).

## Repository layout

```
src/circuit_params.h   Element/key widths, history size, SetVariant enum,
                        and CircuitLayout (the runtime wire-layout math
                        shared by the generator and every CLI tool).
src/gen_circuit.cpp    Describes the functionality (either set-membership
                        variant) with emp-tool's Bit/Integer operators,
                        records it to a Bristol file + a `.meta` sidecar.
src/mpc_session.h      CMPC<2> setup/execute wrapper shared by both roles;
                        LoadCircuit reads a circuit's `.meta` sidecar.
src/protocol_io.h/.cpp Hex/byte/bit conversions, the `.meta` sidecar format,
                        server state file format (set or Bloom filter +
                        history + commitment), client key file, CLI element
                        normalization, and the host-side Bloom-hash mirror.
src/server_main.cpp    Server (party 1) executable.
src/client_main.cpp    Client (party 2) executable.
src/admin_main.cpp     Out-of-band management of the server's set/filter.
scripts/setup_deps.sh  Clones+builds+installs pinned emp-tool/emp-ot/
                        emp-agmpc into deps/local (no system/sudo installs).
scripts/build_circuit.sh  (re)generates build/circuits/gc2pc.txt for a
                        given (variant, size, history-size).
tests/run_demo.sh      Two-process localhost regression/benchmark covering
                        every branch of the circuit, parameterized by
                        variant/size/history-size, reporting total latency
                        and network bytes exchanged across all rounds.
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
scripts/build_circuit.sh build set 16 16                  # writes build/circuits/gc2pc.txt(+.meta)
tests/run_demo.sh --variant set --size 16 --history-size 16  # end-to-end sanity check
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
`client_input_base`/`total_input_bits` in `CircuitLayout`
(`src/circuit_params.h`) and how `server_main.cpp`/`client_main.cpp` build
their `in[]` arrays.

## Running

```sh
# Initialize the server's state to match a circuit's variant/size/history
# capacity (reads build/circuits/gc2pc.txt.meta so this never has to be
# repeated by hand):
build/bin/gc2pc_admin <state-file> init "$(grep ^variant= build/circuits/gc2pc.txt.meta | cut -d= -f2)" \
                                         "$(grep ^size= build/circuits/gc2pc.txt.meta | cut -d= -f2)" \
                                         "$(grep ^history_size= build/circuits/gc2pc.txt.meta | cut -d= -f2)"

# Server: listens on <port>, keeps its state (set/filter, history, commitment) in <state-file>.
build/bin/gc2pc_server <port> build/circuits/gc2pc.txt <state-file>

# Client: reuses (or creates) a persistent key in <key-file>; <element> is
# either a 32-hex-char 128-bit token or an arbitrary string (SHA-256-hashed
# and truncated locally as a convenience -- never inside the 2PC).
build/bin/gc2pc_client <port> build/circuits/gc2pc.txt <key-file> <element>

# Server-side administration of the set/filter (outside the 2PC):
build/bin/gc2pc_admin <state-file> add-set <element>        # 'set' variant
build/bin/gc2pc_admin <state-file> randomize-bloom 0.5       # 'bloom' variant
build/bin/gc2pc_admin <state-file> add-bloom <element>       # 'bloom' variant
build/bin/gc2pc_admin <state-file> show
```

Run the server first (it listens), then the client. See `tests/run_demo.sh`
for a complete scripted sequence (genesis run, a match via the server's
primary set/filter, a match found only via decrypted history, a wrong-key
rejection, and a true negative), for either variant.

### Cross-host deployment

The default build only talks to `127.0.0.1`: `emp-agmpc/cmpc_config.h`
bakes party IP addresses in at *compile time* (`deps/local`'s installed
copy), not read from a runtime config file. To deploy server and client on
separate hosts, edit `IP[1]`/`IP[2]` in
`deps/local/include/emp-agmpc/cmpc_config.h` to the real addresses, then
re-run `cmake --install` for `emp-agmpc` (`deps/src/emp-agmpc/build`) and
rebuild this project against it.

## Regenerating the circuit

Run `scripts/build_circuit.sh [build-dir] <set|bloom> <size> <history-size>`
whenever you want a circuit for a different variant/size/history capacity,
or after changing `src/circuit_params.h` (e.g. key width, `kBloomHashCount`)
or `src/gen_circuit.cpp`'s logic. `mpc_session.h`'s `LoadCircuit` reads the
generated `.meta` sidecar, computes the expected `n1`/`n2`/`n3` from it, and
refuses to run if the actual circuit file doesn't match -- so a stale
circuit/meta pair fails loudly instead of being silently misinterpreted.

## Testing and benchmarking

`tests/run_demo.sh [--variant set|bloom] [--size N] [--history-size N] [--build-dir DIR]`
(re)generates a circuit for the requested variant/size/history capacity,
then runs the server and client as two local processes through five
rounds, asserting the server's printed `result`/`key_ok` against
expectations for: a genesis run, a match via the server's primary
set/filter, a match-history-only match (after that primary match is
removed), a wrong-key rejection that leaves the stored commitment
untouched, and a true negative. Defaults to `--variant set --size 16
--history-size 16`; try `--variant bloom --size 4096` to see the other
representation, or sweep `--size`/`--history-size` to compare how each
variant's gate count scales.

At the end, it prints the **total wall-clock latency** (sum across all five
rounds, excluding the harness's own server-startup delay) and the **total
network bytes exchanged** (sum of both parties' `comm_bytes`, which each
`gc2pc_server`/`gc2pc_client` invocation prints -- see `RunSession` in
`mpc_session.h`, which reports `NetIOMP::count()`, i.e. bytes *sent* by that
party, mirroring emp-agmpc's own `communication<nP>()` benchmarking
convention). Communication is identical across rounds for a fixed
circuit/variant/size, since it depends only on the circuit's shape, not on
input values or the match outcome -- a data-independent-communication
property that comes for free from the underlying garbled-circuit protocol.

Example (`--variant set --size 100 --history-size 100`, one run on a
2018-era desktop CPU -- both numbers scale with circuit size and will vary
by machine):

```
Total latency: 18393 ms
Total communication: 2068.686 MB
```
