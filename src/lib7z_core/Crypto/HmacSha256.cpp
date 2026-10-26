// HmacSha256.cpp — HMAC-SHA256 implementation
// Replaces: CPP/7zip/Crypto/HmacSha256.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Sha256.h"

#include <cstring>

namespace lib7z::codec {
namespace {

class HmacSha256Hasher : public IHasher, public ISetPassword {
    Byte _key[64];
    bool _keySet;
    CSha256 _inner;

  public:
    HmacSha256Hasher() : _keySet(false) { std::memset(_key, 0, sizeof(_key)); }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        Byte keyBlock[64] = {};
        if (size > 64) {
            CSha256 sha;
            Sha256_Init(&sha);
            Sha256_Update(&sha, data, size);
            Sha256_Final(&sha, keyBlock);
        } else {
            std::memcpy(keyBlock, data, size);
        }
        std::memcpy(_key, keyBlock, 64);
        _keySet = true;
        return {};
    }

    auto init() -> void override {
        if (!_keySet)
            return;
        Byte iPad[64];
        for (unsigned i = 0; i < 64; i++)
            iPad[i] = _key[i] ^ 0x36;
        Sha256_Init(&_inner);
        Sha256_Update(&_inner, iPad, 64);
    }

    auto update(const Byte* data, SizeT size) -> void override { Sha256_Update(&_inner, data, size); }

    auto finalize(Byte* digest) -> void override {
        Byte innerDigest[32];
        Sha256_Final(&_inner, innerDigest);

        Byte oPad[64];
        for (unsigned i = 0; i < 64; i++)
            oPad[i] = _key[i] ^ 0x5C;
        CSha256 outer;
        Sha256_Init(&outer);
        Sha256_Update(&outer, oPad, 64);
        Sha256_Update(&outer, innerDigest, 32);
        Sha256_Final(&outer, digest);
    }

    auto digestSize() const -> SizeT override { return 32; }
};

} // anonymous namespace

static struct HmacSha256Reg {
    HmacSha256Reg() {
        core::HashRegistry::instance().add(
            core::HashInfo{0x20711, "HMAC_SHA256", 32},
            []() -> std::unique_ptr<IHasher> { return std::make_unique<HmacSha256Hasher>(); });
    }
} g_hmacSha256Reg;

} // namespace lib7z::codec
