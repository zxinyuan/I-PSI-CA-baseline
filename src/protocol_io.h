// Serialization helpers shared by server_main.cpp, client_main.cpp, and
// admin_main.cpp: hex<->bytes, bytes<->bit arrays (the bool* layout
// CMPC<2>::online expects), the circuit `.meta` sidecar, the server's
// plaintext state file (set/filter, match history, commitment), and the
// host-side mirror of the in-circuit Bloom-filter hash (see gen_circuit.cpp).
//
// Bit-ordering convention (ours alone -- nothing outside this repo needs to
// agree with it): bit i of a byte string is (bytes[i/8] >> (i%8)) & 1, i.e.
// LSB-first within each byte, bytes in the order written. This must stay
// consistent between whoever writes an "in[]" array and whoever the circuit
// (src/gen_circuit.cpp) expects to read it -- it never has to match any
// external standard.
#ifndef GC2PC_PROTOCOL_IO_H__
#define GC2PC_PROTOCOL_IO_H__

#include "circuit_params.h"
#include <openssl/rand.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace gc2pc {

using Bytes = std::vector<uint8_t>;
// One entry per filter bit (0 or 1) -- not bit-packed, for simple indexing;
// packed to bytes only when written to the state file (see BitVecToBytes).
using BitVec = std::vector<uint8_t>;

inline void RandomBytes(uint8_t *out, size_t n) {
  if (RAND_bytes(out, static_cast<int>(n)) != 1)
    throw std::runtime_error("RAND_bytes failed");
}

inline Bytes RandomBytes(size_t n) {
  Bytes b(n);
  RandomBytes(b.data(), n);
  return b;
}

inline std::string HexEncode(const uint8_t *data, size_t n) {
  static const char *kHex = "0123456789abcdef";
  std::string s;
  s.resize(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s[2 * i] = kHex[data[i] >> 4];
    s[2 * i + 1] = kHex[data[i] & 0xf];
  }
  return s;
}
inline std::string HexEncode(const Bytes &b) { return HexEncode(b.data(), b.size()); }

inline int HexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  throw std::runtime_error(std::string("invalid hex character: ") + c);
}

inline Bytes HexDecode(const std::string &s) {
  if (s.size() % 2 != 0) throw std::runtime_error("hex string has odd length: " + s);
  Bytes out(s.size() / 2);
  for (size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<uint8_t>((HexNibble(s[2 * i]) << 4) | HexNibble(s[2 * i + 1]));
  return out;
}

inline Bytes HexDecodeFixed(const std::string &s, size_t expected_bytes, const char *what) {
  Bytes b = HexDecode(s);
  if (b.size() != expected_bytes) {
    std::ostringstream oss;
    oss << what << ": expected " << expected_bytes << " bytes, got " << b.size();
    throw std::runtime_error(oss.str());
  }
  return b;
}

// Decomposes `bytes` (nbits/8 of them) into `nbits` bool entries at dst[0..nbits).
inline void BytesToBits(const uint8_t *bytes, int nbits, bool *dst) {
  for (int i = 0; i < nbits; ++i) dst[i] = ((bytes[i / 8] >> (i % 8)) & 1) != 0;
}

inline void BitsToBytes(const bool *bits, int nbits, uint8_t *bytes) {
  int nbytes = (nbits + 7) / 8;
  std::fill(bytes, bytes + nbytes, 0);
  for (int i = 0; i < nbits; ++i)
    if (bits[i]) bytes[i / 8] |= (1 << (i % 8));
}

constexpr int kElementBytes = kElementBits / 8;
constexpr int kKeyBytes = kKeyBits / 8;
constexpr int kNonceBytes = kNonceBits / 8;
constexpr int kCommitmentBytes = kCommitmentBits / 8;

// ---- Circuit `.meta` sidecar: written by gc2pc_gen_circuit next to the
// circuit file it produces, read by every other tool via LoadCircuit
// (mpc_session.h) so a circuit's (variant, size, history_size) never has to
// be repeated -- and can't drift out of sync -- across invocations.
inline void WriteCircuitMeta(const std::string &circuit_path, const CircuitLayout &layout) {
  std::ofstream out(circuit_path + ".meta", std::ios::trunc);
  if (!out) throw std::runtime_error("cannot write circuit meta file: " + circuit_path + ".meta");
  out << "variant=" << SetVariantName(layout.variant) << "\n";
  out << "size=" << layout.size << "\n";
  out << "history_size=" << layout.history_size << "\n";
}

inline CircuitLayout ReadCircuitMeta(const std::string &circuit_path) {
  std::ifstream in(circuit_path + ".meta");
  if (!in)
    throw std::runtime_error("missing circuit meta file: " + circuit_path +
                              ".meta (regenerate the circuit with scripts/build_circuit.sh)");
  auto next_kv = [&](const char *key) -> std::string {
    std::string line;
    if (!std::getline(in, line)) throw std::runtime_error("truncated circuit meta file");
    std::string prefix = std::string(key) + "=";
    if (line.compare(0, prefix.size(), prefix) != 0)
      throw std::runtime_error("expected '" + prefix + "...' in circuit meta file, got: " + line);
    return line.substr(prefix.size());
  };
  SetVariant variant = ParseSetVariant(next_kv("variant"));
  int size = std::stoi(next_kv("size"));
  int history_size = std::stoi(next_kv("history_size"));
  return ComputeLayout(variant, size, history_size);
}

// ---- Host-side mirror of the in-circuit Bloom-filter hash (see
// gen_circuit.cpp's SplitMix64FinalizerCircuit/BloomLookup). Used by
// admin_main.cpp's `add-bloom` to set the exact filter bits an element
// would need to test positive -- i.e. to perform a real Bloom-filter
// insert, not a shortcut. Must stay bit-for-bit identical to the circuit's
// version or inserted elements will not actually match.
inline uint64_t SplitMix64Finalizer(uint64_t z) {
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  z = z ^ (z >> 31);
  return z;
}

// Low 64 bits of a kElementBytes-byte element, per this file's bit
// convention (bytes[0..7] are exactly wire positions [0,64)).
inline uint64_t ElementLow64(const Bytes &element) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(element[i]) << (8 * i);
  return v;
}

inline std::vector<int> BloomIndices(const Bytes &element, int filter_size) {
  int index_bits = Log2PowerOfTwo(filter_size);
  uint64_t base = ElementLow64(element);
  uint64_t mask = (index_bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << index_bits) - 1);
  std::vector<int> idx(kBloomHashCount);
  for (int i = 0; i < kBloomHashCount; ++i) {
    uint64_t mixed = SplitMix64Finalizer(base ^ kBloomSalts[i]);
    idx[i] = static_cast<int>(mixed & mask);
  }
  return idx;
}

struct HistoryEntry {
  Bytes nonce;      // kNonceBytes
  Bytes ciphertext; // kElementBytes
};

// Packs a 0/1-per-entry BitVec into bytes using this file's bit convention,
// for compact hex storage in the state file.
inline Bytes BitVecToBytes(const BitVec &bits) {
  Bytes out((bits.size() + 7) / 8, 0);
  for (size_t i = 0; i < bits.size(); ++i)
    if (bits[i]) out[i / 8] |= (1 << (i % 8));
  return out;
}

inline BitVec BytesToBitVec(const Bytes &bytes, int nbits) {
  BitVec out(nbits);
  for (int i = 0; i < nbits; ++i) out[i] = (bytes[i / 8] >> (i % 8)) & 1;
  return out;
}

struct ServerState {
  SetVariant variant = SetVariant::kExplicitSet;
  int size = 0; // element count (kExplicitSet) or filter bits (kBloomFilter); must match the circuit's layout.size
  int history_capacity = 0; // must match the circuit's layout.history_size
  bool has_prior_commitment = false;
  Bytes commitment = Bytes(kCommitmentBytes, 0);
  std::vector<Bytes> set;              // used when variant == kExplicitSet, size() <= size
  BitVec bloom_filter;                 // used when variant == kBloomFilter, length == size
  std::vector<HistoryEntry> history;   // size() <= history_capacity

  // If `path` doesn't exist yet, creates fresh state for (default_variant,
  // default_size, default_history_capacity) -- typically taken from the
  // circuit's own .meta, so a brand-new state file always matches whatever
  // circuit it will run against. If it does exist, the file's own
  // variant/size/history_capacity are used as-is (the caller should
  // cross-check them against the circuit it loaded).
  static ServerState LoadOrCreate(const std::string &path, SetVariant default_variant, int default_size,
                                   int default_history_capacity) {
    std::ifstream in(path);
    if (!in) {
      ServerState st;
      st.variant = default_variant;
      st.size = default_size;
      st.history_capacity = default_history_capacity;
      if (default_variant == SetVariant::kBloomFilter) st.bloom_filter.assign(default_size, 0);
      return st;
    }
    ServerState st;
    std::string line;
    auto next_line = [&]() -> std::string {
      if (!std::getline(in, line)) throw std::runtime_error("truncated state file: " + path);
      return line;
    };
    auto kv = [&](const std::string &l, const char *key) -> std::string {
      std::string prefix = std::string(key) + "=";
      if (l.compare(0, prefix.size(), prefix) != 0)
        throw std::runtime_error("expected '" + prefix + "...' in " + path + ", got: " + l);
      return l.substr(prefix.size());
    };
    st.variant = ParseSetVariant(kv(next_line(), "variant"));
    st.size = std::stoi(kv(next_line(), "size"));
    st.history_capacity = std::stoi(kv(next_line(), "history_capacity"));
    st.has_prior_commitment = kv(next_line(), "has_prior_commitment") == "1";
    st.commitment = HexDecodeFixed(kv(next_line(), "commitment"), kCommitmentBytes, "commitment");
    int set_size = std::stoi(kv(next_line(), "set_size"));
    next_line(); // "set:"
    for (int i = 0; i < set_size; ++i)
      st.set.push_back(HexDecodeFixed(next_line(), kElementBytes, "set element"));
    std::string filter_hex = kv(next_line(), "bloom_filter");
    if (!filter_hex.empty())
      st.bloom_filter = BytesToBitVec(HexDecode(filter_hex), st.size);
    else if (st.variant == SetVariant::kBloomFilter)
      st.bloom_filter.assign(st.size, 0);
    int hist_size = std::stoi(kv(next_line(), "history_size"));
    next_line(); // "history:"
    for (int i = 0; i < hist_size; ++i) {
      std::istringstream iss(next_line());
      std::string nonce_hex, ct_hex;
      iss >> nonce_hex >> ct_hex;
      HistoryEntry e;
      e.nonce = HexDecodeFixed(nonce_hex, kNonceBytes, "history nonce");
      e.ciphertext = HexDecodeFixed(ct_hex, kElementBytes, "history ciphertext");
      st.history.push_back(e);
    }
    return st;
  }

  void Save(const std::string &path) const {
    std::ofstream out(path, std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write state file: " + path);
    out << "variant=" << SetVariantName(variant) << "\n";
    out << "size=" << size << "\n";
    out << "history_capacity=" << history_capacity << "\n";
    out << "has_prior_commitment=" << (has_prior_commitment ? 1 : 0) << "\n";
    out << "commitment=" << HexEncode(commitment) << "\n";
    out << "set_size=" << set.size() << "\n";
    out << "set:\n";
    for (auto &e : set) out << HexEncode(e) << "\n";
    out << "bloom_filter=" << (bloom_filter.empty() ? "" : HexEncode(BitVecToBytes(bloom_filter))) << "\n";
    out << "history_size=" << history.size() << "\n";
    out << "history:\n";
    for (auto &e : history) out << HexEncode(e.nonce) << " " << HexEncode(e.ciphertext) << "\n";
  }
};

// Loads a 128-bit client key from `path`, generating and persisting a fresh
// random one if the file does not exist yet. Reusing the same file across
// executions is what "the same secret key" means for the client CLI.
inline Bytes LoadOrCreateClientKey(const std::string &path) {
  std::ifstream in(path);
  if (in) {
    std::string hex;
    in >> hex;
    return HexDecodeFixed(hex, kKeyBytes, "client key file");
  }
  Bytes key = RandomBytes(kKeyBytes);
  std::ofstream out(path, std::ios::trunc);
  if (!out) throw std::runtime_error("cannot write key file: " + path);
  out << HexEncode(key) << "\n";
  return key;
}

// Accepts either a 32-hex-char (128-bit) token directly, or an arbitrary
// string that gets SHA-256 hashed and truncated to 128 bits. Real elements
// in this protocol are fixed-width tokens (e.g. a content hash computed
// upstream); this is purely a CLI convenience, performed locally and never
// inside the 2PC.
Bytes NormalizeElement(const std::string &s);

} // namespace gc2pc

#endif // GC2PC_PROTOCOL_IO_H__
