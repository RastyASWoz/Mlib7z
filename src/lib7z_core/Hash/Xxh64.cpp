// Xxh64.cpp — XXH64 hash implementation
// Wraps C/Xxh64.h

#include "Xxh64.h"

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>

namespace lib7z::codec {
namespace {

class Xxh64Hasher : public IHasher {
    CXxh64 _ctx;

  public:
    auto init() -> void override { Xxh64_Init(&_ctx); }

    auto update(const Byte* data, SizeT size) -> void override { Xxh64_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override {
        UInt64 val = Xxh64_Digest(&_ctx);
        std::memcpy(digest, &val, sizeof(val));
    }

    auto digestSize() const -> SizeT override { return 8; }
};

} // anonymous namespace

static struct Xxh64Reg {
    Xxh64Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x20709, "XXH64", 8}, []() -> std::unique_ptr<IHasher> {
            return std::make_unique<Xxh64Hasher>();
        });
    }
} g_xxh64Reg;

} // namespace lib7z::codec
