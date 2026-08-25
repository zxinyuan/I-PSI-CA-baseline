// Server (garbler role, CMPC party 1) for the maliciously-secure 2PC
// report-matching protocol. Usage:
//   gc2pc_server <port> <circuit-file> <state-file>
//
// The circuit's `<circuit-file>.meta` sidecar (written by gc2pc_gen_circuit)
// determines the set representation (explicit set or Bloom filter) and its
// size; a brand-new state file is initialized to match it, and an existing
// one is checked for consistency. `state-file` holds the server's set X (or
// filter), its encrypted match history, and the client's persisted key
// commitment; it is read before the round and rewritten after, so repeated
// invocations accumulate history exactly as the protocol intends. See
// protocol_io.h for the file format and src/gen_circuit.cpp for exactly
// what the circuit computes.
#include "circuit_params.h"
#include "mpc_session.h"
#include "protocol_io.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

using namespace gc2pc;

namespace {

// `in` must be a zeroed buffer of length layout.total_input_bits; only
// [0, server_input_bits) is ours to fill, [server_input_bits,
// total_input_bits) -- the client's segment -- must stay false (see
// CircuitLayout's client_input_base note).
void FillServerInput(const ServerState &st, const CircuitLayout &layout, bool *in, Bytes &new_nonce_out) {
  if (layout.variant == SetVariant::kExplicitSet) {
    for (int i = 0; i < layout.size; ++i) {
      Bytes elem = (i < static_cast<int>(st.set.size())) ? st.set[i] : RandomBytes(kElementBytes);
      BytesToBits(elem.data(), kElementBits, in + layout.set_or_filter_offset + i * kElementBits);
    }
  } else {
    for (int i = 0; i < layout.size; ++i)
      in[layout.set_or_filter_offset + i] = st.bloom_filter[i] != 0;
  }

  for (int j = 0; j < layout.history_size; ++j) {
    Bytes ct, nonce;
    if (j < static_cast<int>(st.history.size())) {
      ct = st.history[j].ciphertext;
      nonce = st.history[j].nonce;
    } else {
      ct = RandomBytes(kElementBytes);
      nonce = RandomBytes(kNonceBytes);
    }
    BytesToBits(ct.data(), kElementBits, in + layout.hist_ct_offset + j * kElementBits);
    BytesToBits(nonce.data(), kNonceBits, in + layout.hist_nonce_offset + j * kNonceBits);
  }

  new_nonce_out = RandomBytes(kNonceBytes);
  BytesToBits(new_nonce_out.data(), kNonceBits, in + layout.new_nonce_offset);
  BytesToBits(st.commitment.data(), kCommitmentBits, in + layout.commitment_prev_offset);
  in[layout.has_prior_offset] = st.has_prior_commitment;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: %s <port> <circuit-file> <state-file>\n", argv[0]);
    return 1;
  }
  const int port = std::atoi(argv[1]);
  const std::string circuit_path = argv[2];
  const std::string state_path = argv[3];

  LoadedCircuit loaded = LoadCircuit(circuit_path);
  const CircuitLayout &layout = loaded.layout;

  ServerState st = ServerState::LoadOrCreate(state_path, layout.variant, layout.size, layout.history_size);
  if (st.variant != layout.variant || st.size != layout.size || st.history_capacity != layout.history_size) {
    fprintf(stderr,
            "state file %s (variant=%s size=%d history_capacity=%d) does not match circuit %s "
            "(variant=%s size=%d history_size=%d)\n",
            state_path.c_str(), SetVariantName(st.variant).c_str(), st.size, st.history_capacity,
            circuit_path.c_str(), SetVariantName(layout.variant).c_str(), layout.size, layout.history_size);
    return 1;
  }
  if (layout.variant == SetVariant::kExplicitSet && static_cast<int>(st.set.size()) > layout.size) {
    fprintf(stderr, "state file's set exceeds the circuit's capacity (%d)\n", layout.size);
    return 1;
  }
  if (static_cast<int>(st.history.size()) > layout.history_size) {
    fprintf(stderr, "state file's history exceeds the circuit's capacity (%d)\n", layout.history_size);
    return 1;
  }

  std::unique_ptr<bool[]> in(new bool[layout.total_input_bits]());
  std::unique_ptr<bool[]> out(new bool[layout.out_total_bits]());
  Bytes new_nonce;
  FillServerInput(st, layout, in.get(), new_nonce);

  int64_t comm_bytes = RunSession(kServerParty, port, loaded.cf, in.get(), out.get());

  bool result = out[layout.out_result_offset];
  bool key_ok = out[layout.out_key_ok_offset];
  uint8_t commitment[kCommitmentBytes];
  BitsToBytes(out.get() + layout.out_commitment_offset, kCommitmentBits, commitment);
  uint8_t new_entry[kElementBytes];
  BitsToBytes(out.get() + layout.out_new_entry_offset, kElementBits, new_entry);

  st.has_prior_commitment = true;
  st.commitment.assign(commitment, commitment + kCommitmentBytes);
  if (result) {
    HistoryEntry e;
    e.nonce = new_nonce;
    e.ciphertext = Bytes(new_entry, new_entry + kElementBytes);
    st.history.push_back(e);
    if (static_cast<int>(st.history.size()) > layout.history_size)
      st.history.erase(st.history.begin());
  }
  st.Save(state_path);

  printf("result=%d key_ok=%d commitment=%s comm_bytes=%lld\n", result ? 1 : 0, key_ok ? 1 : 0,
         HexEncode(commitment, kCommitmentBytes).c_str(), static_cast<long long>(comm_bytes));
  if (!key_ok) {
    fprintf(stderr,
            "warning: client's key commitment did not match the stored one; "
            "result is forced to 0 and the stored commitment was left unchanged\n");
  }
  return 0;
}
