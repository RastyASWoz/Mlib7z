// Md5.cpp — MD5 hash implementation
// Wraps C/Md5.h

#include "Md5.h"

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

namespace lib7z::codec {
namespace {

class Md5Hasher : public IHasher {
    CMd5 _ctx;

  public:
    auto init() -> void override { Md5_Init(&_ctx); }

    auto update(const Byte* data, SizeT size) -> void override { Md5_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override { Md5_Final(&_ctx, digest); }

    auto digestSize() const -> SizeT override { return MD5_DIGEST_SIZE; }
};

} // anonymous namespace

static struct Md5Reg {
    Md5Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x205, "MD5", MD5_DIGEST_SIZE},
                                           []() -> std::unique_ptr<IHasher> { return std::make_unique<Md5Hasher>(); });
    }
} g_md5Reg;

} // namespace lib7z::codec
