# GC-baseline

A maliciously-secure two-party computation for private report matching,
built on [emp-agmpc](https://github.com/emp-toolkit/emp-agmpc)'s
[authenticated-garbling implementation](https://eprint.iacr.org/2017/030).
This is the baseline for I-PSI-CA.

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
git clone <this-repo> GC-baseline && cd GC-baseline
scripts/setup_deps.sh                                   # one-time
cmake -S . -B build -DCMAKE_PREFIX_PATH="$PWD/deps/local" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
scripts/build_circuit.sh build set 16 16                  # writes build/circuits/gc2pc.txt(+.meta)
tests/run_demo.sh --variant set --size 16 --history-size 16  # end-to-end sanity check
```

Or, for a fully pinned from-scratch reproduction: `docker build -t gc2pc .`
(runs the same steps, plus the demo, during the image build).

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
