// Sha512.cpp — SHA-512 hash implementation
// Wraps C/Sha512.h

#include "Sha512.h"

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

namespace lib7z::codec {
namespace {

class Sha512Hasher : public IHasher {
    CSha512 _ctx;
    unsigned _digestSize;

  public:
    explicit Sha512Hasher(unsigned digestSize = SHA512_DIGEST_SIZE) : _digestSize(digestSize) {}

    auto init() -> void override { Sha512_Init(&_ctx, _digestSize); }

    auto update(const Byte* data, SizeT size) -> void override { Sha512_Update(&_ctx, data, size); }

    auto finalize(Byte* digest) -> void override { Sha512_Final(&_ctx, digest, _digestSize); }

    auto digestSize() const -> SizeT override { return _digestSize; }
};

} // anonymous namespace

static struct Sha512Reg {
    Sha512Reg() {
        core::HashRegistry::instance().add(
            core::HashInfo{0x20705, "SHA512", SHA512_DIGEST_SIZE},
            []() -> std::unique_ptr<IHasher> { return std::make_unique<Sha512Hasher>(SHA512_DIGEST_SIZE); });
        // Also register SHA-384 (SHA-512 with 384-bit digest)
        core::HashRegistry::instance().add(
            core::HashInfo{0x20704, "SHA384", SHA512_384_DIGEST_SIZE},
            []() -> std::unique_ptr<IHasher> { return std::make_unique<Sha512Hasher>(SHA512_384_DIGEST_SIZE); });
    }
} g_sha512Reg;

} // namespace lib7z::codec
