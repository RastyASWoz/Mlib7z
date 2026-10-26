// ZipWriter.cpp -- ZIP archive writer (Local Headers + Central Directory + EOCD)
// Supports: Store(0), Deflate(8), WinZip AES-256 encryption, Zip64 extended format
// PKWARE traditional encryption helpers retained as fallback.

#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "7zCrc.h"
#include "Aes.h"
#include "CpuArch.h"
#include "Sha1.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

namespace lib7z::archive {
namespace {

static constexpr UInt32 kLocalSig = 0x04034B50;
static constexpr UInt32 kCentralSig = 0x02014B50;
static constexpr UInt32 kEocdSig = 0x06054B50;
static constexpr UInt32 kZip64EocdSig = 0x06064B50;
static constexpr UInt32 kZip64LocatorSig = 0x07064B50;

// WinZip AES constants (AES-256)
static constexpr unsigned kWzAesKeySize = 32;
static constexpr unsigned kWzAesSaltSize = 16;
static constexpr unsigned kWzAesPwdVerifSize = 2;
static constexpr unsigned kWzAesMacSize = 10;
static constexpr unsigned kWzAesIterations = 1000;

static void w16(std::vector<Byte>& b, UInt16 v) {
    b.push_back((Byte)v);
    b.push_back((Byte)(v >> 8));
}
static void w32(std::vector<Byte>& b, UInt32 v) {
    for (int i = 0; i < 4; i++) {
        b.push_back((Byte)v);
        v >>= 8;
    }
}
static void w64(std::vector<Byte>& b, UInt64 v) {
    for (int i = 0; i < 8; i++) {
        b.push_back((Byte)v);
        v >>= 8;
    }
}

// --- PKWARE traditional Zip encryption (kept as fallback) ---
#ifdef _MSC_VER
    #pragma warning(push)
    #pragma warning(disable : 4505)
#endif
static void zipCryptoUpdate(UInt32& key0, UInt32& key1, UInt32& key2, Byte b) {
    key0 = CRC_UPDATE_BYTE(key0, b);
    key1 = (key1 + (key0 & 0xFF)) * 0x8088405 + 1;
    key2 = CRC_UPDATE_BYTE(key2, (Byte)(key1 >> 24));
}
static Byte zipCryptoDecryptByte(UInt32 key2) {
    UInt32 temp = key2 | 2;
    return (Byte)((temp * (temp ^ 1)) >> 8);
}
static void zipCryptoInitKeys(const std::string& password, UInt32& key0, UInt32& key1, UInt32& key2) {
    key0 = 0x12345678;
    key1 = 0x23456789;
    key2 = 0x34567890;
    for (Byte c : password)
        zipCryptoUpdate(key0, key1, key2, c);
}
static void zipCryptoTransform(std::vector<Byte>& data, const std::string& password) {
    UInt32 key0, key1, key2;
    zipCryptoInitKeys(password, key0, key1, key2);
    for (auto& b : data) {
        Byte plain = b;
        b = (Byte)(plain ^ zipCryptoDecryptByte(key2));
        zipCryptoUpdate(key0, key1, key2, plain);
    }
}
#ifdef _MSC_VER
    #pragma warning(pop)
#endif

// --- WinZip AES cryptography helpers ---
// HMAC-SHA1
static void wzAesHmacSha1(const Byte* key, SizeT keyLen, const Byte* data, SizeT dataLen, Byte* mac) {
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
static void wzAesPbkdf2(const Byte* pwd, SizeT pwdLen, const Byte* salt, SizeT saltLen, Byte* dk, SizeT dkLen) {
    SizeT blocks = (dkLen + 19) / 20;
    for (UInt32 b = 1; b <= (UInt32)blocks; b++) {
        Byte saltBlock[20 + 4];
        std::memcpy(saltBlock, salt, saltLen);
        UInt32 be = b;
        for (int j = 3; j >= 0; j--) {
            saltBlock[saltLen + j] = (Byte)(be & 0xFF);
            be >>= 8;
        }
        Byte u[20];
        wzAesHmacSha1(pwd, pwdLen, saltBlock, saltLen + 4, u);
        Byte result[20];
        std::memcpy(result, u, 20);
        for (UInt32 i = 1; i < kWzAesIterations; i++) {
            wzAesHmacSha1(pwd, pwdLen, u, 20, u);
            for (unsigned j = 0; j < 20; j++)
                result[j] ^= u[j];
        }
        SizeT copy = (dkLen < 20) ? dkLen : 20;
        std::memcpy(dk, result, copy);
        dk += copy;
        dkLen -= copy;
    }
}

// Generate random salt bytes
static void genSalt(Byte* salt, SizeT saltLen) {
    static bool seeded = false;
    if (!seeded) {
        srand((unsigned)std::time(nullptr) ^ (unsigned)(uintptr_t)salt);
        seeded = true;
    }
    for (SizeT i = 0; i < saltLen; i++)
        salt[i] = (Byte)(rand() & 0xFF);
}

// Encrypt compressed data with WinZip AES-256.
// Returns: [salt(16)][pwdVerif(2)][AES-CTR encrypted payload][HMAC(10)]
static std::vector<Byte> wzAesEncrypt(const std::vector<Byte>& compressed, const std::string& password) {
    AesGenTables();

    // Generate random salt (keySize / 2 = 16 bytes for AES-256)
    Byte salt[kWzAesSaltSize];
    genSalt(salt, kWzAesSaltSize);

    // Derive 66 bytes via PBKDF2: encKey(32) + hmacKey(32) + pwdVerif(2)
    Byte dk[66];
    wzAesPbkdf2((const Byte*)password.data(), (SizeT)password.size(), salt, kWzAesSaltSize, dk,
                2 * kWzAesKeySize + kWzAesPwdVerifSize);

    // Setup AES-CTR state
    // Layout: aes[0..3]=counter, aes[4]=keyMode, aes[5+]=roundKeys
    constexpr unsigned kCtrWords = AES_NUM_IVMRK_WORDS + 4;
    std::vector<Byte> aesBuf(kCtrWords * sizeof(UInt32) + 32);
    uintptr_t addr = (uintptr_t)aesBuf.data();
    addr = (addr + 15) & ~(uintptr_t)15;
    UInt32* aes = (UInt32*)addr;

    // Set encryption key; counter starts at 1 (matching reader-side initialization)
    Aes_SetKey_Enc(aes + 4, dk, kWzAesKeySize);
    std::memset(aes, 0, 16);

    // Assemble output: salt + pwdVerif
    std::vector<Byte> result;
    result.reserve(kWzAesSaltSize + kWzAesPwdVerifSize + compressed.size() + kWzAesMacSize);
    result.insert(result.end(), salt, salt + kWzAesSaltSize);
    result.insert(result.end(), dk + 2 * kWzAesKeySize, dk + 2 * kWzAesKeySize + kWzAesPwdVerifSize);

    // AES-CTR encrypt the compressed data (calling software AesCtr_Code directly)
    alignas(16) Byte ctrBlock[16];
    for (SizeT pos = 0; pos < (SizeT)compressed.size(); pos++) {
        if ((pos & 15) == 0) {
            std::memset(ctrBlock, 0, sizeof(ctrBlock));
            AesCtr_Code(aes, ctrBlock, 1);
        }
        result.push_back((Byte)(compressed[pos] ^ ctrBlock[pos & 15]));
    }

    // Append HMAC-SHA1 (first 10 bytes) over salt + pwdVerif + ciphertext
    Byte mac[20];
    wzAesHmacSha1(dk + kWzAesKeySize, kWzAesKeySize, result.data() + kWzAesSaltSize + kWzAesPwdVerifSize,
                  compressed.size(), mac);
    result.insert(result.end(), mac, mac + kWzAesMacSize);

    return result;
}

// --- Zip entry struct ---
struct ZE {
    std::string name;
    std::vector<Byte> cdata;
    UInt32 crc;
    UInt64 csize, usize;
    UInt16 method;
    UInt16 actualMethod;
    UInt16 dosTime, dosDate;
    UInt64 off;
    bool encrypted = false;
};

// Build extra field for local or central header
static std::vector<Byte> buildExtra(UInt16 method, UInt16 actualMethod, UInt64 csize, UInt64 usize, UInt64 off,
                                    bool central) {
    std::vector<Byte> xtra;

    // WinZip AES extra field (0x9901)
    if (method == 99) {
        // Version(2) | Vendor(2) | Strength(1) | Method(2)
        w16(xtra, 0x9901); // tag
        w16(xtra, 7); // data size
        w16(xtra, 2); // AES version
        w16(xtra, 0x4541); // vendor "AE"
        xtra.push_back(3); // strength: 3 = AES-256
        w16(xtra, actualMethod);
    }

    // Zip64 extended information extra field (0x0001)
    bool needZip64 = (csize > 0xFFFFFFFF) || (usize > 0xFFFFFFFF) || (central && off > 0xFFFFFFFF);
    if (needZip64) {
        UInt16 z64size = 0;
        if (usize > 0xFFFFFFFF)
            z64size += 8;
        if (csize > 0xFFFFFFFF)
            z64size += 8;
        if (central && off > 0xFFFFFFFF)
            z64size += 8;
        w16(xtra, 0x0001);
        w16(xtra, z64size);
        if (usize > 0xFFFFFFFF)
            w64(xtra, usize);
        if (csize > 0xFFFFFFFF)
            w64(xtra, csize);
        if (central && off > 0xFFFFFFFF)
            w64(xtra, off);
    }

    return xtra;
}

// --- ZipWriter ---
class ZipWriter : public ArchiveWriter {
    std::string _password;
    enum class Method { Auto, Store, Deflate };
    Method _method = Method::Auto;
    UInt32 _level = 5;
    bool _aes = true, _explicitEncryption = false;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        if (numProps && (!names || !values))
            return ErrorCode::InvalidArg;
        auto password = _password;
        auto method = _method;
        auto level = _level;
        bool aes = _aes, explicitEncryption = _explicitEncryption;
        for (UInt32 i = 0; i < numProps; ++i) {
            if (names[i] == "password") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value)
                    return ErrorCode::InvalidArg;
                password = *value;
                continue;
            }
            if (names[i] == "mx") {
                auto value = std::get_if<UInt32>(&values[i]);
                if (!value || *value > 9)
                    return ErrorCode::InvalidArg;
                level = *value;
                continue;
            }
            bool compression = names[i] == "method" || names[i] == "m";
            bool encryption = names[i] == "encryption" || names[i] == "em";
            if (!compression && !encryption)
                return ErrorCode::Unsupported;
            auto value = std::get_if<std::string>(&values[i]);
            if (!value)
                return ErrorCode::InvalidArg;
            std::string text = *value;
            std::transform(text.begin(), text.end(), text.begin(),
                           [](unsigned char c) { return (char)std::tolower(c); });
            if (compression) {
                if (text == "copy" || text == "store" || text == "0")
                    method = Method::Store;
                else if (text == "deflate")
                    method = Method::Deflate;
                else
                    return ErrorCode::Unsupported;
            } else {
                if (text == "zipcrypto")
                    aes = false;
                else if (text == "aes256" || text == "aes")
                    aes = true;
                else
                    return ErrorCode::Unsupported;
                explicitEncryption = true;
            }
        }
        _password = std::move(password);
        _method = method;
        _level = level;
        _aes = aes;
        _explicitEncryption = explicitEncryption;
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 n, IArchiveUpdateCallback* cb)
        -> VoidResult override {
        if (!out || (n && !cb) || (_explicitEncryption && _password.empty()))
            return ErrorCode::InvalidArg;
        CrcGenerateTable();
        std::vector<Byte> o;
        std::vector<ZE> es;

        for (UInt32 i = 0; i < n; i++) {
            Int32 nd = 1, np = 1;
            UInt32 ia = 0;
            Z7_TRY(cb->getUpdateItemInfo(i, &nd, &np, &ia));
            std::unique_ptr<io::SequentialReader> in;
            Z7_TRY(cb->getStream(i, &in));
            bool isDir = !in;

            // Read raw data and compute CRC
            std::vector<Byte> raw;
            UInt32 crc = CRC_INIT_VAL;
            Byte b[65536];
            for (;;) {
                if (!in)
                    break;
                auto r = in->read(b, sizeof(b));
                if (!r)
                    return r.error();
                SizeT sz = r.value();
                if (!sz)
                    break;
                crc = CrcUpdate(crc, b, sz);
                raw.insert(raw.end(), b, b + sz);
            }
            UInt32 crcF = CRC_GET_DIGEST(crc);

            // Get file metadata
            std::string name = "file" + std::to_string(i);
            UInt32 dosTime = 0, dosDate = 0;
            if (cb) {
                std::string nm;
                if (cb->getArchiveName(i, &nm))
                    name = std::move(nm);
                FileTime ft;
                if (cb->getArchiveMTime(i, &ft)) {
                    auto converted = time::toDos(ft);
                    dosDate = converted.first;
                    dosTime = converted.second;
                }
            }

            if (isDir && !name.empty() && name.back() != '/')
                name += '/';
            ZE e;
            e.name = std::move(name);
            e.dosTime = (UInt16)dosTime;
            e.dosDate = (UInt16)dosDate;
            e.usize = raw.size();
            e.crc = crcF;
            e.method = 0;
            e.actualMethod = 0;
            e.cdata = std::move(raw);

            // Optional deflate compression
            if (!isDir && _level && _method != Method::Store && (_method == Method::Deflate || e.usize > 32)) {
                auto enc = core::CodecRegistry::instance().createEncoder(0x40108);
                if (!enc)
                    return ErrorCode::Unsupported;
                {
                    codec::CoderProperty level{codec::CoderPropID::Level, _level};
                    Z7_TRY(enc->setProperties(&level, 1));
                    lib7z::io::MemoryReader mr(e.cdata.data(), e.cdata.size());
                    lib7z::io::MemoryWriter mw;
                    Z7_TRY(enc->code(mr, mw, e.usize, {}, cb));
                    if (_method == Method::Deflate || mw.buffer().size() < e.usize) {
                        e.cdata = std::move(mw.buffer());
                        e.method = 8;
                    }
                }
            }

            // Save actual compression method before encryption
            e.actualMethod = e.method;

            e.encrypted = !isDir && !_password.empty();
            bool useWzAes = e.encrypted && _aes;
            if (useWzAes) {
                e.cdata = wzAesEncrypt(e.cdata, _password);
                e.method = 99;
            } else if (e.encrypted) {
                std::vector<Byte> encrypted(12);
                genSalt(encrypted.data(), encrypted.size());
                encrypted[10] = Byte(e.crc >> 16);
                encrypted[11] = Byte(e.crc >> 24);
                encrypted.insert(encrypted.end(), e.cdata.begin(), e.cdata.end());
                zipCryptoTransform(encrypted, _password);
                e.cdata = std::move(encrypted);
            }
            e.csize = e.cdata.size();

            e.off = o.size();
            bool needZip64 = (e.csize > 0xFFFFFFFF) || (e.usize > 0xFFFFFFFF) || (e.off > 0xFFFFFFFF);

            // Build extra field for local header
            std::vector<Byte> xtra = buildExtra(e.method, e.actualMethod, e.csize, e.usize, e.off, false);

            // Write local file header
            UInt16 ver = needZip64 ? 45 : 20;
            UInt16 flags = (UInt16)(0x800 | (e.encrypted ? 1 : 0));
            UInt32 hdrCrc = useWzAes ? 0 : e.crc;
            UInt32 hdrCsize = needZip64 ? 0xFFFFFFFF : (UInt32)e.csize;
            UInt32 hdrUsize = needZip64 ? 0xFFFFFFFF : (UInt32)e.usize;

            w32(o, kLocalSig);
            w16(o, ver);
            w16(o, flags);
            w16(o, e.method);
            w16(o, (UInt16)dosTime);
            w16(o, (UInt16)dosDate);
            w32(o, hdrCrc);
            w32(o, hdrCsize);
            w32(o, hdrUsize);
            w16(o, (UInt16)e.name.size());
            w16(o, (UInt16)xtra.size());
            for (char c : e.name)
                o.push_back((Byte)c);
            o.insert(o.end(), xtra.begin(), xtra.end());
            o.insert(o.end(), e.cdata.begin(), e.cdata.end());

            es.push_back(std::move(e));
            if (cb)
                Z7_TRY(cb->setOperationResult(0));
        }

        // --- Central directory ---
        UInt64 cdOff = o.size();
        for (auto& e : es) {
            bool wzAes = (e.method == 99);
            bool eZip64 = (e.csize > 0xFFFFFFFF) || (e.usize > 0xFFFFFFFF) || (e.off > 0xFFFFFFFF);

            std::vector<Byte> xtra = buildExtra(e.method, e.actualMethod, e.csize, e.usize, e.off, true);

            UInt32 hdrCrc = wzAes ? 0 : e.crc;
            UInt32 hdrCsize = eZip64 ? 0xFFFFFFFF : (UInt32)e.csize;
            UInt32 hdrUsize = eZip64 ? 0xFFFFFFFF : (UInt32)e.usize;
            UInt32 hdrOff = eZip64 ? 0xFFFFFFFF : (UInt32)e.off;

            w32(o, kCentralSig);
            w16(o, eZip64 ? 45 : 20); // version made by
            w16(o, eZip64 ? 45 : 20); // version needed to extract
            w16(o, (UInt16)(0x800 | (e.encrypted ? 1 : 0))); // UTF-8, consistent with local header
            w16(o, e.method);
            w16(o, e.dosTime);
            w16(o, e.dosDate);
            w32(o, hdrCrc);
            w32(o, hdrCsize);
            w32(o, hdrUsize);
            w16(o, (UInt16)e.name.size());
            w16(o, (UInt16)xtra.size());
            w16(o, 0); // comment length
            w16(o, 0); // disk number start
            w16(o, 0); // internal file attributes
            w32(o, 0); // external file attributes
            w32(o, hdrOff);
            for (char c : e.name)
                o.push_back((Byte)c);
            o.insert(o.end(), xtra.begin(), xtra.end());
        }

        UInt64 cdEnd = o.size();
        UInt64 cdSize = cdEnd - cdOff;

        // Determine if Zip64 EOCD is needed
        bool needZip64 = (es.size() > 0xFFFF) || (cdSize > 0xFFFFFFFF) || (cdOff > 0xFFFFFFFF);
        if (!needZip64) {
            for (auto& e : es) {
                if (e.csize > 0xFFFFFFFF || e.usize > 0xFFFFFFFF || e.off > 0xFFFFFFFF) {
                    needZip64 = true;
                    break;
                }
            }
        }

        if (needZip64) {
            // Zip64 End of Central Directory Record
            w32(o, kZip64EocdSig);
            w64(o, 44); // size excluding sig + size
            w16(o, 45); // version made by
            w16(o, 45); // version needed
            w32(o, 0); // disk number
            w32(o, 0); // cd disk
            w64(o, es.size()); // entries on disk
            w64(o, es.size()); // total entries
            w64(o, cdSize); // cd size
            w64(o, cdOff); // cd offset

            // Zip64 End of Central Directory Locator
            w32(o, kZip64LocatorSig);
            w32(o, 0); // disk with Zip64 EOCD
            w64(o, cdEnd); // offset of Zip64 EOCD
            w32(o, 1); // total disks
        }

        // Standard End of Central Directory
        w32(o, kEocdSig);
        w16(o, 0); // disk number
        w16(o, 0); // cd disk
        w16(o, needZip64 ? 0xFFFF : (UInt16)es.size());
        w16(o, needZip64 ? 0xFFFF : (UInt16)es.size());
        w32(o, needZip64 ? 0xFFFFFFFF : (UInt32)cdSize);
        w32(o, needZip64 ? 0xFFFFFFFF : (UInt32)cdOff);
        w16(o, 0); // comment length

        Z7_TRY(out->writeExact(o.data(), o.size()));
        return {};
    }
};

static struct Z {
    Z() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"Zip", {"zip"}, "zip", {'P', 'K', 3, 4}, 0, true, 16, "ZIP"},
            nullptr, // reader registered by ZipHandler
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<ZipWriter>(); }, nullptr});
    }
} g_z;

} // anonymous namespace
} // namespace lib7z::archive

void __zip_writer_anchor() {}
