// RAR decryption primitives adapted from retained RarAes / Rar5Aes algorithms.
// Read-only use; no COM and no external crypto runtime.
#ifndef LIB7Z_RAR_CRYPTO_H
#define LIB7Z_RAR_CRYPTO_H
#include "lib7z/text/Utf.h"

#include "../../Compress/RarBits.h"
#include "Aes.h"
#include "CpuArch.h"
#include "Sha1.h"
#include "Sha256.h"

#include <algorithm>
#include <array>
#include <vector>

namespace lib7z::archive::rarCrypto {
using codec::rar::Invalid;
using Digest = std::array<Byte, 32>;
struct Key {
    Digest aes{}, hash{};
    std::array<Byte, 16> iv{};
    std::array<Byte, 8> check{};
    unsigned size = 32;
};
struct Hmac {
    CSha256 inner, outer;
    Hmac(const Byte* key, SizeT size) {
        Byte block[64] = {};
        if (size > 64) {
            CSha256 state;
            Sha256_Init(&state);
            Sha256_Update(&state, key, size);
            Sha256_Final(&state, block);
        } else if (size)
            std::copy_n(key, size, block);
        Byte pad[64];
        for (unsigned i = 0; i < 64; ++i)
            pad[i] = block[i] ^ 0x36;
        Sha256_Init(&inner);
        Sha256_Update(&inner, pad, 64);
        for (unsigned i = 0; i < 64; ++i)
            pad[i] = block[i] ^ 0x5C;
        Sha256_Init(&outer);
        Sha256_Update(&outer, pad, 64);
    }
    Digest digest(const Byte* bytes, SizeT size) const {
        CSha256 a = inner, b = outer;
        Digest result;
        Sha256_Update(&a, bytes, size);
        Sha256_Final(&a, result.data());
        Sha256_Update(&b, result.data(), result.size());
        Sha256_Final(&b, result.data());
        return result;
    }
};
inline Key key5(const std::string& password, const Byte* salt, unsigned iterations) {
    if (iterations > 24)
        throw Invalid{ErrorCode::Unsupported};
    Hmac hmac(reinterpret_cast<const Byte*>(password.data()), password.size());
    Byte input[20];
    std::copy_n(salt, 16, input);
    input[16] = input[17] = input[18] = 0;
    input[19] = 1;
    Digest value = hmac.digest(input, sizeof(input)), sum = value;
    Key key;
    UInt32 count = (1u << iterations) - 1;
    for (unsigned stage = 0; stage < 3; ++stage) {
        for (; count; --count) {
            value = hmac.digest(value.data(), value.size());
            for (unsigned i = 0; i < 32; ++i)
                sum[i] ^= value[i];
        }
        if (stage == 0)
            key.aes = sum;
        else if (stage == 1)
            key.hash = sum;
        else
            for (unsigned i = 0; i < 8; ++i)
                key.check[i] = sum[i] ^ sum[i + 8] ^ sum[i + 16] ^ sum[i + 24];
        count = 16;
    }
    return key;
}
inline Key key3(const std::string& password, const Byte* salt) {
    auto bytes = text::passwordBytes(password);
    if (bytes.size() > 254)
        bytes.resize(254);
    if (salt)
        bytes.insert(bytes.end(), salt, salt + 8);
    Key key;
    key.size = 16;
    CSha1 sha;
    Sha1_Init(&sha);
    Byte digest[20];
    UInt32 position = 0;
    for (UInt32 round = 0; round < (1u << 18); ++round) {
        Sha1_Update(&sha, bytes.data(), bytes.size());
        // Match the historical SHA-1 password-buffer mutation for long passwords.
        UInt32 end = (position + (UInt32)bytes.size()) & ~63u;
        if (end > position + 64)
            for (UInt32 block = (position & ~63u) + 64; block < end; block += 64) {
                Byte* data = bytes.data() + block - position;
                UInt32 words[80];
                for (unsigned i = 0; i < 16; ++i)
                    words[i] = GetBe32(data + i * 4);
                for (unsigned i = 16; i < 80; ++i) {
                    UInt32 value = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16];
                    words[i] = (value << 1) | (value >> 31);
                }
                for (unsigned i = 0; i < 16; ++i) {
                    SetUi32(data + i * 4, words[64 + i]);
                }
            }
        position += (UInt32)bytes.size();
        Byte number[3] = {(Byte)round, (Byte)(round >> 8), (Byte)(round >> 16)};
        Sha1_Update(&sha, number, 3);
        position += 3;
        if (!(round & 0x3FFF)) {
            CSha1 copy = sha;
            Sha1_Final(&copy, digest);
            key.iv[round >> 14] = digest[19];
        }
    }
    Sha1_Final(&sha, digest);
    for (unsigned i = 0; i < 16; ++i)
        key.aes[i] = digest[(i & ~3u) + 3 - (i & 3)];
    return key;
}
class CbcDecoder {
    alignas(16) UInt32 _state[AES_NUM_IVMRK_WORDS];

  public:
    CbcDecoder(const Key& key, const Byte* iv) {
        static const bool initialized = [] {
            AesGenTables();
            return true;
        }();
        (void)initialized;
        Aes_SetKey_Dec(_state + 4, key.aes.data(), key.size);
        AesCbc_Init(_state, iv);
    }

    void decode(Byte* buffer, SizeT size) { AesCbc_Decode(_state, buffer, size / 16); }
};
inline std::vector<Byte> decrypt(const Byte* bytes, SizeT size, const Key& key, const Byte* iv) {
    if (size & 15)
        throw Invalid{};
    CbcDecoder decoder(key, iv);
    std::vector<Byte> result(size);
    alignas(16) Byte buffer[65536];
    for (SizeT position = 0; position < size;) {
        SizeT length = std::min<SizeT>(size - position, sizeof(buffer));
        std::copy_n(bytes + position, length, buffer);
        decoder.decode(buffer, length);
        std::copy_n(buffer, length, result.data() + position);
        position += length;
    }
    return result;
}
inline UInt32 crcMac(UInt32 crc, const Key& key) {
    Byte bytes[4];
    SetUi32(bytes, crc);
    Hmac hmac(key.hash.data(), key.hash.size());
    auto digest = hmac.digest(bytes, 4);
    UInt32 result = 0;
    for (unsigned i = 0; i < 8; ++i)
        result ^= GetUi32(digest.data() + i * 4);
    return result;
}
} // namespace lib7z::archive::rarCrypto
#endif
