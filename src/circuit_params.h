// Circuit parameters shared between the circuit generator
// (src/gen_circuit.cpp) and the server/client runtime (src/server_main.cpp,
// src/client_main.cpp, src/admin_main.cpp).
//
// The widths below are fixed at compile time. The server's set
// representation, however, is a *runtime* choice (see SetVariant) with a
// runtime size -- gc2pc_gen_circuit takes variant+size as command-line
// arguments and builds a circuit of that exact shape, writing a `.meta`
// sidecar file next to it that server_main/client_main/gc2pc_admin read
// back (via ComputeLayout) so every tool agrees on the wire layout of
// whatever circuit is actually loaded, without the caller having to repeat
// --variant/--size on every invocation.
#ifndef GC2PC_CIRCUIT_PARAMS_H__
#define GC2PC_CIRCUIT_PARAMS_H__

#include <cstdint>
#include <stdexcept>
#include <string>

namespace gc2pc {

// Width of a set element / report token, and of the AES key / block used
// for the match-history keystream cipher. Kept equal to 128 so a single
// AES-128 block covers one token with no multi-block chaining.
constexpr int kElementBits = 128;
constexpr int kKeyBits = 128;
constexpr int kNonceBits = 128;

// Width of the commitment digest (one SHA-256 compression call).
constexpr int kCommitmentBits = 256;

// Suggested default match-history capacity for CLI tools/scripts. Like the
// set/filter size, the history capacity actually used is a *runtime*
// parameter (passed to gc2pc_gen_circuit, recorded in the circuit's `.meta`
// sidecar, and echoed into the state file's history_capacity field) -- this
// constant isn't read anywhere in ComputeLayout itself. Unused history
// slots are filled with fresh random values every execution (see
// server_main.cpp), never a fixed sentinel, so they cannot collide with a
// real element except with cryptographically negligible probability.
constexpr int kHistorySize = 16;

// ---- Server set representation ----
//
// kExplicitSet: the server's set X is `size` explicit kElementBits-wide
// private elements; membership is `size` equality checks OR-ed together
// (as in the original single-variant version of this circuit).
//
// kBloomFilter: the server's set is represented as a `size`-bit Bloom
// filter (size must be a power of two -- see ResolveBloomSize); membership
// is kBloomHashCount oblivious lookups into the (private) filter bits at
// indices derived from `y`, AND-ed together. This trades exact membership
// (and O(size) equality-check gates) for a much smaller/larger circuit
// depending on how `size` compares to a real element count -- exactly the
// trade-off this repo's two variants exist to let you measure.
enum class SetVariant { kExplicitSet, kBloomFilter };

inline SetVariant ParseSetVariant(const std::string &s) {
  if (s == "set") return SetVariant::kExplicitSet;
  if (s == "bloom") return SetVariant::kBloomFilter;
  throw std::runtime_error("unknown variant '" + s + "' (expected 'set' or 'bloom')");
}

inline std::string SetVariantName(SetVariant v) {
  return v == SetVariant::kExplicitSet ? "set" : "bloom";
}

// Number of Bloom-filter hash functions (index lookups) per membership
// test. Fixed rather than derived from an "expected element count" --
// this repo's Bloom filter is exercised as a raw (variant, size, fill
// density) benchmark point, not built from inserting a modeled real-world
// set, so there is no target false-positive rate to optimize k against.
// At the ~50% fill density the end-to-end test uses, a k-probe lookup's
// false-positive rate against an *unrelated* element is ~0.5^k; k=10 keeps
// that below 0.1% so the demo's true-negative check isn't flaky, while
// still being a small addition next to the circuit's ~700K AES/SHA gates.
constexpr int kBloomHashCount = 10;

// Independent-looking 64-bit salts, one per hash function: index_i is
// derived from mixing (low 64 bits of y) XOR kBloomSalts[i] -- see
// BloomHashMix64 in protocol_io.h (host side) and gen_circuit.cpp's
// in-circuit mirror of the same function. Arbitrary odd constants with
// good bit dispersion; not security-sensitive (a Bloom filter's index
// distribution is not itself a hardness assumption anything relies on).
constexpr uint64_t kBloomSalts[kBloomHashCount] = {
    0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL, 0x94d049bb133111ebULL, 0xd6e8feb86659fd93ULL,
    0xff51afd7ed558ccdULL, 0xc4ceb9fe1a85ec53ULL, 0x2545f4914f6cdd1dULL, 0x87c37b91114253d5ULL,
    0x4cf5ad432745937fULL, 0x9e3779b185ebca87ULL,
};

// Rounds a requested Bloom filter size up to the next power of two (>=2,
// so at least a 1-bit index exists), returning the size actually used.
inline int ResolveBloomSize(int requested) {
  int size = 1;
  while (size < requested) size <<= 1;
  if (size < 2) size = 2;
  return size;
}

inline int Log2PowerOfTwo(int size) {
  int bits = 0;
  while ((1 << bits) < size) ++bits;
  return bits;
}

// Full wire layout of one generated circuit. Computed identically by
// gen_circuit.cpp (to build the circuit) and by mpc_session.h's
// LoadCircuit (from the `.meta` sidecar, to interpret an already-built
// one) -- see the module comment above.
struct CircuitLayout {
  SetVariant variant;
  int size;          // element count (kExplicitSet) or filter bits (kBloomFilter)
  int history_size;
  int bloom_index_bits; // log2(size), only meaningful for kBloomFilter

  // Server (n1) input segment, in order:
  //   set_or_filter[size] * (kElementBits if kExplicitSet else 1)
  //   history_ciphertext[history_size] * kElementBits
  //   history_nonce[history_size] * kNonceBits
  //   new_nonce * kNonceBits
  //   commitment_prev * kCommitmentBits
  //   has_prior_commitment * 1
  int set_or_filter_offset;
  int set_or_filter_bits;
  int hist_ct_offset;
  int hist_nonce_offset;
  int new_nonce_offset;
  int commitment_prev_offset;
  int has_prior_offset;
  int server_input_bits; // n1

  // Client (n2) input segment, in order: y * kElementBits, sk * kKeyBits.
  int y_offset;
  int sk_offset;
  int client_input_bits; // n2

  // CMPC<2>::online requires EVERY party to pass a full-length array of
  // n1+n2 bits (server's n1 wires first, then client's n2 wires), each
  // party filling in only the segment it owns and leaving the rest false
  // -- the wire-mask XOR-reconstruction across parties depends on
  // non-owners contributing exactly 0. client_input_base is where the
  // client's fields (y_offset/sk_offset, relative to its own segment) land
  // in that combined array.
  int client_input_base;
  int total_input_bits;

  // Output (n3) segment, in order: result, key_ok, persisted_commitment,
  // new_history_entry.
  int out_result_offset;
  int out_key_ok_offset;
  int out_commitment_offset;
  int out_new_entry_offset;
  int out_total_bits; // n3
};

inline CircuitLayout ComputeLayout(SetVariant variant, int size, int history_size) {
  CircuitLayout L{};
  L.variant = variant;
  L.size = size;
  L.history_size = history_size;
  L.bloom_index_bits = variant == SetVariant::kBloomFilter ? Log2PowerOfTwo(size) : 0;

  L.set_or_filter_offset = 0;
  L.set_or_filter_bits = size * (variant == SetVariant::kExplicitSet ? kElementBits : 1);
  L.hist_ct_offset = L.set_or_filter_offset + L.set_or_filter_bits;
  L.hist_nonce_offset = L.hist_ct_offset + history_size * kElementBits;
  L.new_nonce_offset = L.hist_nonce_offset + history_size * kNonceBits;
  L.commitment_prev_offset = L.new_nonce_offset + kNonceBits;
  L.has_prior_offset = L.commitment_prev_offset + kCommitmentBits;
  L.server_input_bits = L.has_prior_offset + 1;

  L.y_offset = 0;
  L.sk_offset = L.y_offset + kElementBits;
  L.client_input_bits = L.sk_offset + kKeyBits;

  L.client_input_base = L.server_input_bits;
  L.total_input_bits = L.server_input_bits + L.client_input_bits;

  L.out_result_offset = 0;
  L.out_key_ok_offset = 1;
  L.out_commitment_offset = 2;
  L.out_new_entry_offset = L.out_commitment_offset + kCommitmentBits;
  L.out_total_bits = L.out_new_entry_offset + kElementBits;
  return L;
}

} // namespace gc2pc

#endif // GC2PC_CIRCUIT_PARAMS_H__
