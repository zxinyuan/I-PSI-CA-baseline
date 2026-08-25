// Generates the Bristol-format circuit consumed by emp-agmpc's
// BristolFormat/CMPC<2> loader (src/server_main.cpp, src/client_main.cpp).
// Usage:
//   gc2pc_gen_circuit <aes-bristol-path> <sha256-bristol-path> <output-path> <set|bloom> <size> <history-size>
//
// Approach: describe the functionality once using emp-tool's ordinary
// Bit/Integer operator-overloading API (the same style emp-sh2pc uses),
// running it under emp-tool's PlainCircExec/PlainProt "recording" backend
// (setup_plain_prot/finalize_plain_prot). That backend evaluates the graph
// on dummy (zero) inputs while writing every gate it fires to a Bristol
// text file as a side effect -- so the emitted file's *structure* is
// exactly the real circuit, independent of the dummy values used here.
// (See emp-tool/test/gen_circuit.cpp for the upstream pattern this
// mirrors.) The AES-128 and SHA-256 sub-circuits are pulled in as
// pre-built Bristol files shipped with emp-tool and composed in via
// BristolFormat::compute(), rather than reimplemented gate-by-gate.
//
// Party tagging: ALICE (party 1) = server, BOB (party 2) = client. This
// matches how src/server_main.cpp and src/client_main.cpp invoke CMPC<2>.
//
// IMPORTANT: every value derived from a secret input must flow through
// Bit/Integer operators only (equal, ^, |, &, If(...)). Never branch in
// plain C++ on a value derived from a secret (e.g. `if (someBit.reveal...)`)
// -- that would make the *shape* of the recorded circuit depend on the
// dummy inputs used here, instead of always computing the full
// combinational function as real 2PC execution requires.
#include "emp-tool/emp-tool.h"
#include "circuit_params.h"
#include "protocol_io.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using namespace emp;
using namespace std;
using namespace gc2pc;

namespace {

Integer AesEncrypt(BristolFormat &aes_cf, const Integer &key, const Integer &block_in) {
  vector<Bit> out(kElementBits);
  aes_cf.compute(out.data(), key.bits.data(), block_in.bits.data());
  return Integer(out);
}

// Feeds sk, zero-padded to one 512-bit block, through the shipped SHA-256
// compression-function circuit. This is NOT standards-compliant SHA-256
// padding (no 1-bit / length suffix) -- it is a fixed, self-consistent
// domain-specific commitment function used only by this circuit to bind a
// client to its key across executions. It must never be compared against
// an externally computed SHA-256(sk).
Integer CommitKey(BristolFormat &sha_cf, const Integer &sk) {
  vector<Bit> msg(512, Bit(false, PUBLIC));
  for (int i = 0; i < kKeyBits; ++i) msg[i] = sk.bits[i];
  vector<Bit> digest(kCommitmentBits);
  Bit dummy; // n2 == 0 for this circuit; pointer is never dereferenced.
  sha_cf.compute(digest.data(), msg.data(), &dummy);
  return Integer(digest);
}

// In-circuit mirror of protocol_io.h's SplitMix64Finalizer -- must stay
// bit-for-bit identical (host-side is used by admin_main.cpp's `add-bloom`
// to compute which filter bits a real insert should set).
Integer SplitMix64FinalizerCircuit(Integer z) {
  Integer c1(64, (int64_t)0xbf58476d1ce4e5b9ULL, PUBLIC);
  Integer c2(64, (int64_t)0x94d049bb133111ebULL, PUBLIC);
  z = (z ^ (z >> 30)) * c1;
  z = (z ^ (z >> 27)) * c2;
  z = z ^ (z >> 31);
  return z;
}

// Obliviously selects filter[index] via a one-hot OR-of-ANDs decoder: for
// each candidate position j, compare index==j and AND-in filter[j]. This is
// O(filter.size() * index.size()) gates -- simple and clearly correct,
// which is what a reference "baseline" implementation should optimize for,
// at the cost of not being gate-count-optimal (a balanced select/mux tree
// would do better, at the cost of requiring filter.size() to be handled as
// a power of two throughout rather than just for the index width).
Bit BloomLookup(const vector<Bit> &filter, const Integer &index) {
  Bit acc(false, PUBLIC);
  int index_bits = static_cast<int>(index.size());
  for (int j = 0; j < static_cast<int>(filter.size()); ++j) {
    Integer j_const(index_bits, (int64_t)j, PUBLIC);
    Bit eq = (index == j_const);
    acc = acc | (eq & filter[j]);
  }
  return acc;
}

// Bloom-filter membership test for `y` against `filter` (size = a power of
// two, per ResolveBloomSize): kBloomHashCount independent-looking indices
// are derived from the low 64 bits of `y` (full 128-bit entropy is not
// needed just to spread indices across a much smaller filter), and the
// filter must be set at every one of them.
Bit BloomMembership(const vector<Bit> &filter, const Integer &y, int index_bits) {
  Integer y_low64(vector<Bit>(y.bits.begin(), y.bits.begin() + 64));
  Bit match(true, PUBLIC);
  for (int i = 0; i < kBloomHashCount; ++i) {
    Integer salt(64, (int64_t)kBloomSalts[i], PUBLIC);
    Integer mixed = SplitMix64FinalizerCircuit(y_low64 ^ salt);
    Integer index(vector<Bit>(mixed.bits.begin(), mixed.bits.begin() + index_bits));
    match = match & BloomLookup(filter, index);
  }
  return match;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 7) {
    fprintf(stderr,
            "usage: %s <aes-bristol-path> <sha256-bristol-path> <output-path> <set|bloom> <size> <history-size>\n",
            argv[0]);
    return 1;
  }
  const string aes_path = argv[1];
  const string sha_path = argv[2];
  const string out_path = argv[3];
  const SetVariant variant = ParseSetVariant(argv[4]);
  int requested_size = std::atoi(argv[5]);
  if (requested_size <= 0) {
    fprintf(stderr, "size must be positive\n");
    return 1;
  }
  int history_size = std::atoi(argv[6]);
  if (history_size <= 0) {
    fprintf(stderr, "history-size must be positive\n");
    return 1;
  }
  int size = requested_size;
  if (variant == SetVariant::kBloomFilter) {
    size = ResolveBloomSize(requested_size);
    if (size != requested_size)
      fprintf(stderr, "note: rounded Bloom filter size up from %d to %d (must be a power of two)\n",
              requested_size, size);
  }
  const CircuitLayout layout = ComputeLayout(variant, size, history_size);

  setup_plain_prot(true, out_path);
  {
    BristolFormat aes_cf(aes_path.c_str());
    BristolFormat sha_cf(sha_path.c_str());
    if (aes_cf.n1 != kKeyBits || aes_cf.n2 != kElementBits || aes_cf.n3 != kElementBits) {
      fprintf(stderr, "unexpected AES circuit shape: n1=%d n2=%d n3=%d\n", aes_cf.n1, aes_cf.n2, aes_cf.n3);
      return 1;
    }
    if (sha_cf.n1 != 512 || sha_cf.n2 != 0 || sha_cf.n3 != kCommitmentBits) {
      fprintf(stderr, "unexpected SHA-256 circuit shape: n1=%d n2=%d n3=%d\n", sha_cf.n1, sha_cf.n2, sha_cf.n3);
      return 1;
    }

    // ---- Server (ALICE) inputs ----
    vector<Integer> set_elems;
    vector<Bit> filter;
    if (variant == SetVariant::kExplicitSet) {
      set_elems.resize(layout.size);
      for (int i = 0; i < layout.size; ++i) set_elems[i] = Integer(kElementBits, (int64_t)0, ALICE);
    } else {
      filter.resize(layout.size);
      for (int i = 0; i < layout.size; ++i) filter[i] = Bit(false, ALICE);
    }

    vector<Integer> hist_ct(layout.history_size);
    for (int j = 0; j < layout.history_size; ++j) hist_ct[j] = Integer(kElementBits, (int64_t)0, ALICE);

    vector<Integer> hist_nonce(layout.history_size);
    for (int j = 0; j < layout.history_size; ++j) hist_nonce[j] = Integer(kNonceBits, (int64_t)0, ALICE);

    Integer new_nonce(kNonceBits, (int64_t)0, ALICE);
    Integer commitment_prev(kCommitmentBits, (int64_t)0, ALICE);
    Bit has_prior_commitment(false, ALICE);

    // ---- Client (BOB) inputs ----
    Integer y(kElementBits, (int64_t)0, BOB);
    Integer sk(kKeyBits, (int64_t)0, BOB);

    // ---- Server-set membership (explicit-set equality OR, or Bloom test) ----
    Bit match_set(false, PUBLIC);
    if (variant == SetVariant::kExplicitSet) {
      for (int i = 0; i < layout.size; ++i) match_set = match_set | (set_elems[i] == y);
    } else {
      match_set = BloomMembership(filter, y, layout.bloom_index_bits);
    }

    // ---- Match-history membership (decrypt-then-compare) ----
    Bit match_history(false, PUBLIC);
    for (int j = 0; j < layout.history_size; ++j) {
      Integer keystream = AesEncrypt(aes_cf, sk, hist_nonce[j]);
      Integer plaintext = keystream ^ hist_ct[j];
      match_history = match_history | (plaintext == y);
    }

    Bit any_match = match_set | match_history;

    // ---- Key-commitment consistency ----
    Integer commitment_new = CommitKey(sha_cf, sk);
    Bit commitment_matches = (commitment_new == commitment_prev);
    // On a client's first-ever execution the server has no prior
    // commitment to check against; has_prior_commitment=false bypasses
    // the check so this run's key establishes the commitment instead.
    Bit key_ok = If(has_prior_commitment, commitment_matches, Bit(true, PUBLIC));

    Bit result = key_ok & any_match;

    // Only persist a new commitment when key_ok holds (first-ever run, or
    // a confirmed-consistent key); otherwise keep the previously stored
    // commitment untouched so a key-mismatch attempt cannot overwrite it.
    Integer persisted_commitment = If(key_ok, commitment_new, commitment_prev);

    // Always compute a fixed-width new-history-entry ciphertext so its
    // presence on the wire reveals nothing beyond `result` itself; it only
    // contains real data when the match (with a valid key) succeeded.
    Integer new_ct = AesEncrypt(aes_cf, sk, new_nonce) ^ y;
    Integer new_history_entry = If(result, new_ct, Integer(kElementBits, (int64_t)0, PUBLIC));

    // ---- Reveal (CMPC<2>::online only ever delivers output to party 1,
    // i.e. the server -- see mpc.h; the client's output buffer is left
    // untouched). Order here must match CircuitLayout's out_* offsets.
    bool commitment_buf[kCommitmentBits];
    bool new_entry_buf[kElementBits];
    result.reveal<bool>();
    key_ok.reveal<bool>();
    persisted_commitment.revealBools(commitment_buf);
    new_history_entry.revealBools(new_entry_buf);
  }
  finalize_plain_prot();

  BristolFormat check(out_path.c_str());
  if (check.n1 != layout.server_input_bits || check.n2 != layout.client_input_bits ||
      check.n3 != layout.out_total_bits) {
    fprintf(stderr,
            "generated circuit shape mismatch: n1=%d (want %d) n2=%d (want %d) n3=%d (want %d)\n",
            check.n1, layout.server_input_bits, check.n2, layout.client_input_bits, check.n3,
            layout.out_total_bits);
    return 1;
  }
  WriteCircuitMeta(out_path, layout);
  fprintf(stderr, "wrote %s (%s variant, size=%d, history_size=%d): %d gates, %d wires, n1=%d n2=%d n3=%d\n",
          out_path.c_str(), SetVariantName(variant).c_str(), size, history_size, check.num_gate,
          check.num_wire, check.n1, check.n2, check.n3);
  return 0;
}
