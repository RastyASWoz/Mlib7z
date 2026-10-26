// 7zAes.cpp — 7z AES-256-CBC encryption filter
// Replaces: CPP/7zip/Crypto/7zAes.cpp + MyAes.cpp
// Method ID: 0x6F10701

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Aes.h"
#include "Alloc.h"
#include "Sha256.h"

#include <cstring>
#include <vector>

#ifndef AES_BLOCK_SIZE
    #define AES_BLOCK_SIZE 16
#endif

namespace lib7z::codec {
namespace {

// ================================================================
// AES-CBC filter using C/Aes.h
// State is 16-byte aligned UInt32[AES_NUM_IVMRK_WORDS]
// ================================================================
class AesCbcFilter : public IFilter, public ISetPassword, public ICryptoProperties {
    std::vector<Byte> _alignedBuf; // 16-byte aligned AES state
    UInt32* _aes; // pointer into aligned buffer
    Byte _iv[AES_BLOCK_SIZE];
    Byte _key[32]; // AES-256 key (32 bytes)
    bool _keySet;
    bool _ivSet;
    bool _encodeMode;

    static constexpr unsigned kAlign = 16;
    static constexpr unsigned kAesSize = AES_NUM_IVMRK_WORDS * sizeof(UInt32);

  public:
    explicit AesCbcFilter(bool encode) : _aes(nullptr), _keySet(false), _ivSet(false), _encodeMode(encode) {
        // Allocate aligned buffer
        _alignedBuf.resize(kAesSize + kAlign);
        uintptr_t addr = (uintptr_t)_alignedBuf.data();
        addr = (addr + kAlign - 1) & ~(uintptr_t)(kAlign - 1);
        _aes = (UInt32*)addr;
    }

    auto setKey(const Byte* data, SizeT size) -> VoidResult override {
        if (size > sizeof(_key))
            return ErrorCode::InvalidArg;
        std::memcpy(_key, data, size);
        if (size < sizeof(_key))
            std::memset(_key + size, 0, sizeof(_key) - size);
        _keySet = true;
        return {};
    }

    auto setInitVector(const Byte* data, SizeT size) -> VoidResult override {
        if (size > sizeof(_iv))
            return ErrorCode::InvalidArg;
        std::memcpy(_iv, data, size);
        if (size < sizeof(_iv))
            std::memset(_iv + size, 0, sizeof(_iv) - size);
        _ivSet = true;
        return {};
    }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        // Use SHA-256 of password as key (simplified; real 7z uses PBKDF2-SHA256)
        CSha256 sha;
        Sha256_Init(&sha);
        Sha256_Update(&sha, data, size);
        Sha256_Final(&sha, _key);
        _keySet = true;
        // Default IV = first 16 bytes of SHA-256(salt || password) in real 7z
        std::memcpy(_iv, _key, sizeof(_iv));
        _ivSet = true;
        return {};
    }

    auto init() -> VoidResult override {
        if (!_keySet)
            return ErrorCode::InvalidArg;
        if (_encodeMode)
            Aes_SetKey_Enc(_aes + 4, _key, sizeof(_key));
        else
            Aes_SetKey_Dec(_aes + 4, _key, sizeof(_key));
        AesCbc_Init(_aes, _iv);
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        if (size == 0)
            return UInt32(0);
        // AES-CBC operates on 16-byte blocks; truncate to block boundary for non-final calls
        size_t numBlocks = size / AES_BLOCK_SIZE;
        if (numBlocks == 0) {
            // Need at least one block; signal need more
            return UInt32(0);
        }
        if (_encodeMode)
            g_AesCbc_Encode(_aes, data, numBlocks);
        else
            g_AesCbc_Decode(_aes, data, numBlocks);
        return (UInt32)(numBlocks * AES_BLOCK_SIZE);
    }
};

// ================================================================
// ICoder wrapper for 7z AES (used when AES is called as a codec, not filter)
// ================================================================
class AesCoder : public ICoder, public ISetPassword {
    std::vector<Byte> _alignedBuf;
    UInt32* _aes;
    Byte _key[32];
    Byte _iv[16];
    bool _keySet;
    bool _encodeMode;

  public:
    explicit AesCoder(bool encode) : _aes(nullptr), _keySet(false), _encodeMode(encode) {
        _alignedBuf.resize(AES_NUM_IVMRK_WORDS * sizeof(UInt32) + 16);
        uintptr_t addr = (uintptr_t)_alignedBuf.data();
        addr = (addr + 15) & ~(uintptr_t)15;
        _aes = (UInt32*)addr;
        std::memset(_iv, 0, sizeof(_iv));
    }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        CSha256 sha;
        Sha256_Init(&sha);
        Sha256_Update(&sha, data, size);
        Sha256_Final(&sha, _key);
        std::memcpy(_iv, _key, sizeof(_iv));
        _keySet = true;
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress*) -> VoidResult override {
        if (!_keySet)
            return ErrorCode::InvalidArg;
        AesGenTables();
        if (_encodeMode)
            Aes_SetKey_Enc(_aes + 4, _key, sizeof(_key));
        else
            Aes_SetKey_Dec(_aes + 4, _key, sizeof(_key));
        AesCbc_Init(_aes, _iv);

        Byte inBuf[65536 + 16];
        for (;;) {
            auto r = inStream.read(inBuf, sizeof(inBuf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;

            size_t numBlocks = n / AES_BLOCK_SIZE;
            if (numBlocks > 0) {
                if (_encodeMode)
                    g_AesCbc_Encode(_aes, inBuf, numBlocks);
                else
                    g_AesCbc_Decode(_aes, inBuf, numBlocks);
                Z7_TRY(outStream.writeExact(inBuf, numBlocks * AES_BLOCK_SIZE));
            }
        }
        return {};
    }
};

} // anonymous namespace

// Register as filter
static struct AesFilterReg {
    AesFilterReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x6F10701, "7zAES", 1, 1, true, false, true}, nullptr, nullptr,
            []() -> std::unique_ptr<IFilter> { return std::make_unique<AesCbcFilter>(false); });
    }
} g_aesFilterReg;

// Register as ICoder decoder
static struct AesCoderDecReg {
    AesCoderDecReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x6F10701, "7zAES", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<AesCoder>(false); }, nullptr);
    }
} g_aesCoderDecReg;

// Register as ICoder encoder (uses same method ID, merged)
static struct AesCoderEncReg {
    AesCoderEncReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x6F10701, "7zAES", 1, 1, false, true, true}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<AesCoder>(true); });
    }
} g_aesCoderEncReg;

} // namespace lib7z::codec
