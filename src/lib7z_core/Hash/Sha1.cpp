// Sha1.cpp — SHA-1 hash implementation
// Wraps C/Sha1.h

#include "Sha1.h"

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

namespace lib7z::codec {
namespace {

class Sha1Hasher : public IHasher {
    CSha1 _ctx;

  public:
    auto init() -> void override { Sha1_Init(&_ctx); }

    auto update(const Byte* data, SizeT size) -> void override { Sha1_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override { Sha1_Final(&_ctx, digest); }

    auto digestSize() const -> SizeT override { return SHA1_DIGEST_SIZE; }
};

} // anonymous namespace

static struct Sha1Reg {
    Sha1Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x20701, "SHA1", SHA1_DIGEST_SIZE},
                                           []() -> std::unique_ptr<IHasher> { return std::make_unique<Sha1Hasher>(); });
    }
} g_sha1Reg;

} // namespace lib7z::codec
