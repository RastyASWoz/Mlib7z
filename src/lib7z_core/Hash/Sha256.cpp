// Sha256.cpp — SHA-256 hash implementation
// Wraps C/Sha256.h

#include "Sha256.h"

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

namespace lib7z::codec {
namespace {

class Sha256Hasher : public IHasher {
    CSha256 _ctx;

  public:
    auto init() -> void override { Sha256_Init(&_ctx); }

    auto update(const Byte* data, SizeT size) -> void override { Sha256_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override { Sha256_Final(&_ctx, digest); }

    auto digestSize() const -> SizeT override { return SHA256_DIGEST_SIZE; }
};

} // anonymous namespace

static struct Sha256Reg {
    Sha256Reg() {
        core::HashRegistry::instance().add(
            core::HashInfo{0x20702, "SHA256", SHA256_DIGEST_SIZE},
            []() -> std::unique_ptr<IHasher> { return std::make_unique<Sha256Hasher>(); });
    }
} g_sha256Reg;

} // namespace lib7z::codec
