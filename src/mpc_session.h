// Thin wrapper around emp-agmpc's CMPC<2> setup/execute sequence, shared by
// server_main.cpp (party 1) and client_main.cpp (party 2). Party 1 is the
// only one CMPC<2>::online ever writes a real result into (see mpc.h) --
// that structural asymmetry is what gives this protocol its "server learns
// the result, client learns nothing" property, with no extra masking needed.
#ifndef GC2PC_MPC_SESSION_H__
#define GC2PC_MPC_SESSION_H__

#include <emp-tool/emp-tool.h>
#include "emp-agmpc/emp-agmpc.h"
#include "circuit_params.h"
#include "protocol_io.h"
#include <stdexcept>
#include <string>

namespace gc2pc {

constexpr int kParties = 2;
constexpr int kServerParty = 1;
constexpr int kClientParty = 2;

struct LoadedCircuit {
  emp::BristolFormat cf;
  CircuitLayout layout;
};

// Reads `<path>.meta` (written by gc2pc_gen_circuit) to reconstruct the
// circuit's layout, then loads the Bristol file itself and cross-checks its
// actual n1/n2/n3 against what that layout predicts -- catching a stale or
// hand-edited circuit/meta pair rather than silently misinterpreting it.
inline LoadedCircuit LoadCircuit(const std::string &path) {
  CircuitLayout layout = ReadCircuitMeta(path);
  emp::BristolFormat cf(path.c_str());
  if (cf.n1 != layout.server_input_bits || cf.n2 != layout.client_input_bits ||
      cf.n3 != layout.out_total_bits) {
    throw std::runtime_error(
        "circuit file " + path + " does not match its .meta (n1=" + std::to_string(cf.n1) +
        " vs " + std::to_string(layout.server_input_bits) + ", n2=" + std::to_string(cf.n2) +
        " vs " + std::to_string(layout.client_input_bits) + ", n3=" + std::to_string(cf.n3) +
        " vs " + std::to_string(layout.out_total_bits) +
        "); regenerate both with scripts/build_circuit.sh");
  }
  return LoadedCircuit{std::move(cf), layout};
}

// Runs one full CMPC<2> execution as `party` (1=server, 2=client) and fills
// `output` (length layout.out_total_bits; ignored/untouched by the library
// for party != 1). `input` must be exactly layout.total_input_bits long
// *for both parties* (CMPC<2>::online reads the full n1+n2 range on every
// call) with only the caller's own segment populated and the rest left
// false -- see CircuitLayout's client_input_base note in circuit_params.h.
//
// Returns the number of bytes *this party sent* across the whole session
// (setup + online), mirroring emp-agmpc's own `communication<nP>(ios)`
// helper (test/test.h) -- NetIO's byte counter only tracks sends, so the
// other party's own RunSession call reports its own (generally different)
// sent-byte count; callers wanting total bytes exchanged should sum both.
inline int64_t RunSession(int party, int port, emp::BristolFormat &cf, bool *input, bool *output) {
  using namespace emp;
  NetIOMP<kParties> io(party, port);
#ifdef LOCALHOST
  NetIOMP<kParties> io2(party, port + 2 * (kParties + 1) * (kParties + 1) + 1);
#else
  NetIOMP<kParties> io2(party, port + 2 * (kParties + 1));
#endif
  NetIOMP<kParties> *ios[2] = {&io, &io2};
  ThreadPool pool(2 * (kParties - 1) + 2);

  CMPC<kParties> mpc(ios, &pool, party, &cf);
  mpc.function_independent();
  mpc.function_dependent();
  mpc.online(input, output);

  return io.count() + io2.count();
}

} // namespace gc2pc

#endif // GC2PC_MPC_SESSION_H__
