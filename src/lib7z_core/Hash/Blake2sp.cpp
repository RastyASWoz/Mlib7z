// Blake2sp.cpp — BLAKE2sp hash implementation
// Wraps C/Blake2.h

#ifdef _MSC_VER
    #pragma warning(push)
    #pragma warning(disable : 4324) // CBlake2sp has MY_ALIGN(64) causing padding
#endif

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Blake2.h"

namespace lib7z::codec {
namespace {

class Blake2spHasher : public IHasher {
    CBlake2sp _ctx;

  public:
    auto init() -> void override { Blake2sp_Init(&_ctx); }

    auto update(const Byte* data, SizeT size) -> void override { Blake2sp_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override { Blake2sp_Final(&_ctx, digest); }

    auto digestSize() const -> SizeT override { return Z7_BLAKE2S_DIGEST_SIZE; }
};

} // anonymous namespace

static struct Blake2spReg {
    Blake2spReg() {
        core::HashRegistry::instance().add(
            core::HashInfo{0x2070A, "BLAKE2sp", Z7_BLAKE2S_DIGEST_SIZE},
            []() -> std::unique_ptr<IHasher> { return std::make_unique<Blake2spHasher>(); });
    }
} g_blake2spReg;

} // namespace lib7z::codec

#ifdef _MSC_VER
    #pragma warning(pop)
#endif
