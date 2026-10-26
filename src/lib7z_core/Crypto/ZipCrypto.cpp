// ZipCrypto.cpp — PKWARE traditional Zip encryption
// Replaces: CPP/7zip/Crypto/ZipCrypto.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"

#include <cstring>

namespace lib7z::codec {
namespace {

// PKWARE Zip encryption is a simple stream cipher based on CRC-32 feedback.
// Three 32-bit keys are initialized from the password, then updated with
// the plaintext/ciphertext bytes.

class ZipCryptoFilter : public IFilter, public ISetPassword {
    UInt32 _key0, _key1, _key2;
    UInt32 _saved0, _saved1, _saved2;
    bool _decode;

    static Byte decryptByte(UInt32 key2) {
        UInt32 temp = key2 | 2;
        return (Byte)((temp * (temp ^ 1)) >> 8);
    }

    static void updateKeys(UInt32& key0, UInt32& key1, UInt32& key2, Byte b) {
        key0 = CRC_UPDATE_BYTE(key0, b);
        key1 = (key1 + (key0 & 0xFF)) * 0x8088405 + 1;
        key2 = CRC_UPDATE_BYTE(key2, (Byte)(key1 >> 24));
    }

  public:
    explicit ZipCryptoFilter(bool decode) : _key0(0), _key1(0), _key2(0), _decode(decode) {
        _saved0 = 0x12345678;
        _saved1 = 0x23456789;
        _saved2 = 0x34567890;
    }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        _key0 = 0x12345678;
        _key1 = 0x23456789;
        _key2 = 0x34567890;
        for (SizeT i = 0; i < size; i++)
            updateKeys(_key0, _key1, _key2, data[i]);
        _saved0 = _key0;
        _saved1 = _key1;
        _saved2 = _key2;
        return {};
    }

    auto init() -> VoidResult override {
        _key0 = _saved0;
        _key1 = _saved1;
        _key2 = _saved2;
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        for (UInt32 i = 0; i < size; i++) {
            if (_decode) {
                Byte b = (Byte)(data[i] ^ decryptByte(_key2));
                updateKeys(_key0, _key1, _key2, b);
                data[i] = b;
            } else {
                // For encode: read original byte, encrypt it, update keys with original
                Byte b = data[i];
                data[i] = (Byte)(b ^ decryptByte(_key2));
                updateKeys(_key0, _key1, _key2, b);
            }
        }
        return size;
    }
};

} // anonymous namespace

static struct ZipCryptoReg {
    ZipCryptoReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x6F10101, "ZipCrypto", 1, 1, true, true, true}, nullptr, nullptr,
            []() -> std::unique_ptr<IFilter> { return std::make_unique<ZipCryptoFilter>(false); });
    }
} g_zipCryptoReg;

} // namespace lib7z::codec
