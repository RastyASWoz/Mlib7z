// HmacSha1.cpp — HMAC-SHA1 implementation
// Replaces: CPP/7zip/Crypto/HmacSha1.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Sha1.h"

#include <cstring>

namespace lib7z::codec {
namespace {

class HmacSha1Hasher : public IHasher, public ISetPassword {
    Byte _key[64];
    Byte _keyBlock[64];
    bool _keySet;
    CSha1 _inner;

  public:
    HmacSha1Hasher() : _keySet(false) { std::memset(_key, 0, sizeof(_key)); }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        std::memset(_keyBlock, 0, 64);
        if (size > 64) {
            CSha1 sha;
            Sha1_Init(&sha);
            Sha1_Update(&sha, data, size);
            Sha1_Final(&sha, _keyBlock);
        } else {
            std::memcpy(_keyBlock, data, size);
        }
        std::memcpy(_key, _keyBlock, 64);
        _keySet = true;
        return {};
    }

    auto init() -> void override {
        if (!_keySet)
            return;
        Byte iPad[64];
        for (unsigned i = 0; i < 64; i++)
            iPad[i] = _key[i] ^ 0x36;
        Sha1_Init(&_inner);
        Sha1_Update(&_inner, iPad, 64);
    }

    auto update(const Byte* data, SizeT size) -> void override { Sha1_Update(&_inner, data, size); }

    auto finalize(Byte* digest) -> void override {
        Byte innerDigest[20];
        Sha1_Final(&_inner, innerDigest);

        Byte oPad[64];
        for (unsigned i = 0; i < 64; i++)
            oPad[i] = _key[i] ^ 0x5C;
        CSha1 outer;
        Sha1_Init(&outer);
        Sha1_Update(&outer, oPad, 64);
        Sha1_Update(&outer, innerDigest, 20);
        Sha1_Final(&outer, digest);
    }

    auto digestSize() const -> SizeT override { return 20; }
};

} // anonymous namespace

static struct HmacSha1Reg {
    HmacSha1Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x20710, "HMAC_SHA1", 20}, []() -> std::unique_ptr<IHasher> {
            return std::make_unique<HmacSha1Hasher>();
        });
    }
} g_hmacSha1Reg;

} // namespace lib7z::codec
