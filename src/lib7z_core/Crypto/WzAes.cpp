// WzAes.cpp — WinZip AES encryption (CTR mode, HMAC-SHA1, PBKDF2)
// Replaces: CPP/7zip/Crypto/WzAes.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Aes.h"
#include "Sha1.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kAesBlockSize = 16;
static constexpr unsigned kSaltSizeMax = 16;
static constexpr unsigned kPwdVerifSize = 2;
static constexpr unsigned kMacSize = 10;
static constexpr unsigned kNumKeyGenIterations = 1000;

// HMAC-SHA1 helper
static void hmacSha1(const Byte* key, SizeT keyLen, const Byte* data, SizeT dataLen, Byte* mac) {
    Byte keyBlock[64] = {};
    if (keyLen > 64) {
        CSha1 sha;
        Sha1_Init(&sha);
        Sha1_Update(&sha, key, keyLen);
        Sha1_Final(&sha, keyBlock);
    } else {
        std::memcpy(keyBlock, key, keyLen);
    }
    Byte iPad[64], oPad[64];
    for (unsigned i = 0; i < 64; i++) {
        iPad[i] = keyBlock[i] ^ 0x36;
        oPad[i] = keyBlock[i] ^ 0x5C;
    }

    CSha1 sha;
    Sha1_Init(&sha);
    Sha1_Update(&sha, iPad, 64);
    Sha1_Update(&sha, data, dataLen);
    Byte inner[20];
    Sha1_Final(&sha, inner);

    Sha1_Init(&sha);
    Sha1_Update(&sha, oPad, 64);
    Sha1_Update(&sha, inner, 20);
    Sha1_Final(&sha, mac);
}

// PBKDF2-HMAC-SHA1
static void pbkdf2HmacSha1(const Byte* pwd, SizeT pwdLen, const Byte* salt, SizeT saltLen, UInt32 iterations, Byte* dk,
                           SizeT dkLen) {
    SizeT blocks = (dkLen + 19) / 20;
    for (UInt32 b = 1; b <= (UInt32)blocks; b++) {
        Byte u[20];
        Byte saltBe[20 + 4];
        std::memcpy(saltBe, salt, saltLen);
        UInt32 be = b;
        for (int j = 3; j >= 0; j--) {
            saltBe[saltLen + j] = (Byte)(be & 0xFF);
            be >>= 8;
        }

        hmacSha1(pwd, pwdLen, saltBe, saltLen + 4, u);
        Byte result[20];
        std::memcpy(result, u, 20);

        for (UInt32 i = 1; i < iterations; i++) {
            hmacSha1(pwd, pwdLen, u, 20, u);
            for (unsigned j = 0; j < 20; j++)
                result[j] ^= u[j];
        }

        SizeT copy = 20;
        if (copy > dkLen)
            copy = dkLen;
        std::memcpy(dk, result, copy);
        dk += copy;
        dkLen -= copy;
    }
}

class WzAesFilter : public IFilter, public ISetPassword {
    std::vector<Byte> _alignedBuf;
    UInt32* _aes;
    Byte _key[32];
    Byte _salt[kSaltSizeMax];
    UInt32 _keySize;
    unsigned _pos;
    int _hmacCalc;

    Byte _macKey[20];
    Byte _hmacCtx_key[64];
    Byte _hmacCtx_data[20]; // accumulated HMAC data

    bool _decode;
    bool _inited;
    bool _passwordChecked;

  public:
    explicit WzAesFilter(bool decode)
        : _aes(nullptr),
          _keySize(16),
          _pos(kAesBlockSize),
          _hmacCalc(0),
          _decode(decode),
          _inited(false),
          _passwordChecked(false) {
        _alignedBuf.resize(AES_NUM_IVMRK_WORDS * sizeof(UInt32) + 16);
        uintptr_t addr = (uintptr_t)_alignedBuf.data();
        addr = (addr + 15) & ~(uintptr_t)15;
        _aes = (UInt32*)addr;
        std::memset(_salt, 0, sizeof(_salt));
        std::memset(_key, 0, sizeof(_key));
        std::memset(_hmacCtx_key, 0, sizeof(_hmacCtx_key));
        std::memset(_hmacCtx_data, 0, sizeof(_hmacCtx_data));
    }

    auto setPassword(const Byte* data, SizeT size) -> VoidResult override {
        Byte dk[64 + 2];
        // Salt must be set externally (e.g., from archive header)
        pbkdf2HmacSha1(data, size, _salt, 8, kNumKeyGenIterations, dk, 2 * _keySize + kPwdVerifSize);

        std::memcpy(_key, dk, _keySize);
        std::memcpy(_macKey, dk + _keySize, _keySize);

        Aes_SetKey_Enc(_aes, _key, _keySize);
        _passwordChecked = true;
        return {};
    }

    auto setSalt(const Byte* data, SizeT size) -> VoidResult {
        SizeT n = size < kSaltSizeMax ? size : kSaltSizeMax;
        std::memcpy(_salt, data, n);
        return {};
    }

    auto init() -> VoidResult override {
        _pos = kAesBlockSize;
        _inited = true;
        _hmacCalc = 0;
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        // AES-CTR mode: ciphertext → plaintext (decrypt) or plaintext → ciphertext (encrypt)
        // We XOR data with AES-encrypted counter stream
        UInt32 processed = 0;
        while (processed < size) {
            if (_pos >= kAesBlockSize) {
                // Encrypt counter block
                UInt32* ctr = _aes + 4;
                // Increment 64-bit counter
                for (int i = 0; i < 4; i++) {
                    ctr[i]++;
                    if (ctr[i] != 0)
                        break;
                }
                g_AesCtr_Code(_aes + 4, (Byte*)(_aes), 1);
                _pos = 0;
            }
            data[processed] ^= ((Byte*)(_aes))[_pos];
            _pos++;
            processed++;
        }
        return size;
    }
};

} // anonymous namespace

static struct WzAesReg {
    WzAesReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x6F10401, "WzAES", 1, 1, true, true, true}, nullptr, nullptr,
            []() -> std::unique_ptr<IFilter> { return std::make_unique<WzAesFilter>(false); });
    }
} g_wzAesReg;

} // namespace lib7z::codec
