#include "protocol_io.h"
#include <openssl/evp.h>

namespace gc2pc {

Bytes NormalizeElement(const std::string &s) {
  bool is_hex = s.size() == static_cast<size_t>(kElementBytes) * 2 &&
                s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
  if (is_hex) return HexDecode(s);

  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx, s.data(), s.size()) != 1 ||
      EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
    if (ctx) EVP_MD_CTX_free(ctx);
    throw std::runtime_error("SHA-256 hashing failed");
  }
  EVP_MD_CTX_free(ctx);
  return Bytes(digest, digest + kElementBytes);
}

} // namespace gc2pc
