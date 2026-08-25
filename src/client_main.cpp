// Client (executor role, CMPC party 2) for the maliciously-secure 2PC
// report-matching protocol. Usage:
//   gc2pc_client <port> <circuit-file> <key-file> <element>
//
// `key-file` is created with a fresh random 128-bit key on first use and
// reused on every later invocation -- that reuse is what "the same secret
// key across executions" means here; the server's commitment check (inside
// the circuit) is what actually enforces it. `element` is either a 32-hex-
// char 128-bit token or an arbitrary string (SHA-256-hashed and truncated
// locally as a convenience -- see protocol_io.h). The circuit's set
// representation (explicit set vs. Bloom filter) and size are irrelevant
// to the client -- it always contributes exactly the same y/sk shape.
//
// By design (see mpc_session.h) CMPC<2>::online never writes a real value
// into this party's output buffer, so the client learns nothing about the
// outcome -- consistent with the "server only" output policy.
#include "circuit_params.h"
#include "mpc_session.h"
#include "protocol_io.h"
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

using namespace gc2pc;

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: %s <port> <circuit-file> <key-file> <element>\n", argv[0]);
    return 1;
  }
  const int port = std::atoi(argv[1]);
  const std::string circuit_path = argv[2];
  const std::string key_path = argv[3];
  const std::string element_arg = argv[4];

  Bytes key = LoadOrCreateClientKey(key_path);
  Bytes y = NormalizeElement(element_arg);

  LoadedCircuit loaded = LoadCircuit(circuit_path);
  const CircuitLayout &layout = loaded.layout;

  // `in` is the full total_input_bits-length array CMPC<2>::online expects
  // from every party; only our segment [client_input_base,
  // total_input_bits) is ours to fill, the server's segment must stay
  // false (see CircuitLayout's client_input_base note).
  std::unique_ptr<bool[]> in(new bool[layout.total_input_bits]());
  std::unique_ptr<bool[]> out(new bool[layout.out_total_bits]());
  BytesToBits(y.data(), kElementBits, in.get() + layout.client_input_base + layout.y_offset);
  BytesToBits(key.data(), kKeyBits, in.get() + layout.client_input_base + layout.sk_offset);

  int64_t comm_bytes = RunSession(kClientParty, port, loaded.cf, in.get(), out.get());

  printf("done (element=%s) comm_bytes=%lld\n", HexEncode(y).c_str(), static_cast<long long>(comm_bytes));
  return 0;
}
