// Out-of-band administration of the server's local state file: managing the
// set X (or Bloom filter) is the server's own business, entirely outside
// the 2PC protocol. Usage:
//   gc2pc_admin <state-file> init <set|bloom> <size> <history-size>
//   gc2pc_admin <state-file> add-set <element>
//   gc2pc_admin <state-file> add-bloom <element>
//   gc2pc_admin <state-file> remove-bloom <element>
//   gc2pc_admin <state-file> randomize-bloom <density 0..1>
//   gc2pc_admin <state-file> show
#include "circuit_params.h"
#include "protocol_io.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

using namespace gc2pc;

namespace {

ServerState RequireExisting(const std::string &path) {
  std::ifstream probe(path);
  if (!probe)
    throw std::runtime_error("state file " + path + " does not exist yet -- run 'init' first "
                              "(or start the server once, which auto-creates it from the circuit's .meta)");
  // variant/size/history_capacity are read from the file itself; the
  // defaults passed here are unused since LoadOrCreate only applies them
  // when the file is missing.
  return ServerState::LoadOrCreate(path, SetVariant::kExplicitSet, 0, 0);
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr,
            "usage:\n"
            "  %s <state-file> init <set|bloom> <size> <history-size>\n"
            "  %s <state-file> add-set <element>\n"
            "  %s <state-file> add-bloom <element>\n"
            "  %s <state-file> remove-bloom <element>\n"
            "  %s <state-file> randomize-bloom <density 0..1>\n"
            "  %s <state-file> show\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
    return 1;
  }
  const std::string state_path = argv[1];
  const std::string cmd = argv[2];

  try {
    if (cmd == "init") {
      if (argc != 6) {
        fprintf(stderr, "usage: %s <state-file> init <set|bloom> <size> <history-size>\n", argv[0]);
        return 1;
      }
      std::ifstream probe(state_path);
      if (probe) {
        fprintf(stderr, "state file %s already exists; remove it first if you want to reinitialize\n",
                state_path.c_str());
        return 1;
      }
      SetVariant variant = ParseSetVariant(argv[3]);
      int requested_size = std::atoi(argv[4]);
      int history_capacity = std::atoi(argv[5]);
      int size = requested_size;
      if (variant == SetVariant::kBloomFilter) {
        size = ResolveBloomSize(requested_size);
        if (size != requested_size)
          printf("note: rounded Bloom filter size up from %d to %d (must be a power of two)\n",
                 requested_size, size);
      }
      ServerState st = ServerState::LoadOrCreate(state_path, variant, size, history_capacity);
      st.Save(state_path);
      printf("initialized %s: variant=%s size=%d history_capacity=%d\n", state_path.c_str(),
             SetVariantName(variant).c_str(), size, history_capacity);
    } else if (cmd == "add-set") {
      if (argc != 4) {
        fprintf(stderr, "usage: %s <state-file> add-set <element>\n", argv[0]);
        return 1;
      }
      ServerState st = RequireExisting(state_path);
      if (st.variant != SetVariant::kExplicitSet) {
        fprintf(stderr, "state file's variant is '%s', not 'set'\n", SetVariantName(st.variant).c_str());
        return 1;
      }
      if (static_cast<int>(st.set.size()) >= st.size) {
        fprintf(stderr, "set is already at capacity (%d)\n", st.size);
        return 1;
      }
      Bytes elem = NormalizeElement(argv[3]);
      st.set.push_back(elem);
      st.Save(state_path);
      printf("added %s to set (size now %zu/%d)\n", HexEncode(elem).c_str(), st.set.size(), st.size);
    } else if (cmd == "add-bloom") {
      if (argc != 4) {
        fprintf(stderr, "usage: %s <state-file> add-bloom <element>\n", argv[0]);
        return 1;
      }
      ServerState st = RequireExisting(state_path);
      if (st.variant != SetVariant::kBloomFilter) {
        fprintf(stderr, "state file's variant is '%s', not 'bloom'\n", SetVariantName(st.variant).c_str());
        return 1;
      }
      Bytes elem = NormalizeElement(argv[3]);
      std::vector<int> idx = BloomIndices(elem, st.size);
      for (int i : idx) st.bloom_filter[i] = 1;
      st.Save(state_path);
      printf("inserted %s into Bloom filter at indices:", HexEncode(elem).c_str());
      for (int i : idx) printf(" %d", i);
      printf("\n");
    } else if (cmd == "remove-bloom") {
      // Clears exactly the bits `add-bloom` would have set for this
      // element. Real Bloom filters don't generally support deletion
      // (clearing a bit can un-match some *other* member sharing it) --
      // this is a test/debug utility for isolating the match-history path
      // in a controlled single-element scenario, not a general operation.
      if (argc != 4) {
        fprintf(stderr, "usage: %s <state-file> remove-bloom <element>\n", argv[0]);
        return 1;
      }
      ServerState st = RequireExisting(state_path);
      if (st.variant != SetVariant::kBloomFilter) {
        fprintf(stderr, "state file's variant is '%s', not 'bloom'\n", SetVariantName(st.variant).c_str());
        return 1;
      }
      Bytes elem = NormalizeElement(argv[3]);
      std::vector<int> idx = BloomIndices(elem, st.size);
      for (int i : idx) st.bloom_filter[i] = 0;
      st.Save(state_path);
      printf("cleared %s's Bloom filter indices:", HexEncode(elem).c_str());
      for (int i : idx) printf(" %d", i);
      printf("\n");
    } else if (cmd == "randomize-bloom") {
      if (argc != 4) {
        fprintf(stderr, "usage: %s <state-file> randomize-bloom <density 0..1>\n", argv[0]);
        return 1;
      }
      ServerState st = RequireExisting(state_path);
      if (st.variant != SetVariant::kBloomFilter) {
        fprintf(stderr, "state file's variant is '%s', not 'bloom'\n", SetVariantName(st.variant).c_str());
        return 1;
      }
      double density = std::atof(argv[3]);
      if (density < 0.0 || density > 1.0) {
        fprintf(stderr, "density must be between 0 and 1\n");
        return 1;
      }
      uint8_t threshold = static_cast<uint8_t>(density * 255.0);
      Bytes coins = RandomBytes(st.size);
      for (int i = 0; i < st.size; ++i) st.bloom_filter[i] = coins[i] < threshold ? 1 : 0;
      st.Save(state_path);
      int set_bits = 0;
      for (auto b : st.bloom_filter) set_bits += b;
      printf("randomized Bloom filter: %d/%d bits set (%.1f%% density)\n", set_bits, st.size,
             100.0 * set_bits / st.size);
    } else if (cmd == "show") {
      ServerState st = RequireExisting(state_path);
      printf("variant=%s size=%d\n", SetVariantName(st.variant).c_str(), st.size);
      printf("history_capacity=%d\n", st.history_capacity);
      printf("has_prior_commitment=%d\n", st.has_prior_commitment ? 1 : 0);
      printf("commitment=%s\n", HexEncode(st.commitment).c_str());
      if (st.variant == SetVariant::kExplicitSet) {
        printf("set (%zu/%d):\n", st.set.size(), st.size);
        for (auto &e : st.set) printf("  %s\n", HexEncode(e).c_str());
      } else {
        int set_bits = 0;
        for (auto b : st.bloom_filter) set_bits += b;
        printf("bloom_filter: %d/%d bits set (%.1f%% density)\n", set_bits, st.size,
               st.size ? 100.0 * set_bits / st.size : 0.0);
      }
      printf("history (%zu/%d):\n", st.history.size(), st.history_capacity);
      for (auto &e : st.history)
        printf("  nonce=%s ciphertext=%s\n", HexEncode(e.nonce).c_str(), HexEncode(e.ciphertext).c_str());
    } else {
      fprintf(stderr, "unknown command: %s\n", cmd.c_str());
      return 1;
    }
  } catch (const std::exception &e) {
    fprintf(stderr, "error: %s\n", e.what());
    return 1;
  }
  return 0;
}
