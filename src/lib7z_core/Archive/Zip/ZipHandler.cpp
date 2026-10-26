// ZipHandler.cpp — ZIP archive handler (full EOCD + Central Directory + extract)
// Replaces: CPP/7zip/Archive/Zip/ZipHandler.cpp + ZipIn.cpp
// Supports: Store(0), Deflate(8), Deflate64(9), BZip2(12), LZMA(14)
//           PKWARE encryption + WinZip AES (99)

#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"
#include "7zCrc.h"
#include "Aes.h"
#include "Sha1.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace lib7z::archive {
namespace {

static constexpr UInt32 kLocalSig = 0x04034B50;
static constexpr UInt32 kCentralSig = 0x02014B50;
static constexpr UInt32 kEocdSig = 0x06054B50;
static constexpr UInt32 kZip64EocdSig = 0x06064B50;
static constexpr UInt32 kZip64LocatorSig = 0x07064B50;
static constexpr UInt32 kEocdMinSize = 22;
static constexpr UInt32 kEocdMaxComment = 65535;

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
static void zipCryptoTransform(Byte* data, SizeT size, const std::string& password) {
    UInt32 key0, key1, key2;
    zipCryptoInitKeys(password, key0, key1, key2);
    for (SizeT i = 0; i < size; ++i) {
        Byte c = data[i];
        data[i] = (Byte)(c ^ zipCryptoDecryptByte(key2));
        zipCryptoUpdate(key0, key1, key2, data[i]); // update with plaintext (decrypted byte)
    }
}

// WinZip AES (method 99) helpers
static constexpr unsigned kWzAesPwdVerifSize = 2;
static constexpr unsigned kWzAesMacSize = 10;
static constexpr unsigned kWzAesIterations = 1000;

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

static bool wzAesDecrypt(const Byte* pwd, SizeT pwdLen, const Byte* salt, unsigned keySize, Byte* data, SizeT dataSize,
                         const Byte* fileMac) {
    unsigned saltSize = keySize / 2;
    Byte dk[64 + 2];
    wzAesPbkdf2(pwd, pwdLen, salt, saltSize, dk, 2 * keySize + kWzAesPwdVerifSize);
    for (unsigned j = 0; j < kWzAesPwdVerifSize; j++)
        if (data[saltSize + j] != dk[2 * keySize + j])
            return false;

    AesGenTables();
    constexpr unsigned kCtrWords = AES_NUM_IVMRK_WORDS + 4;
    std::vector<Byte> aesBuf(kCtrWords * sizeof(UInt32) + 32);
    uintptr_t addr = (uintptr_t)aesBuf.data();
    addr = (addr + 15) & ~(uintptr_t)15;
    UInt32* aes = (UInt32*)addr;
    Aes_SetKey_Enc(aes + 4, dk, keySize);
    std::memset(aes, 0, 16);

    SizeT compOffset = saltSize + kWzAesPwdVerifSize;
    SizeT toDecrypt = dataSize - compOffset - kWzAesMacSize;
    Byte* encData = data + compOffset;
    // Authenticate ciphertext, excluding the salt and password verifier.
    if (fileMac) {
        Byte computedMac[20];
        wzAesHmacSha1(dk + keySize, keySize, encData, toDecrypt, computedMac);
        if (std::memcmp(fileMac, computedMac, kWzAesMacSize) != 0)
            return false;
    }
    alignas(16) Byte ctrBlock[16];
    for (SizeT pos = 0; pos < toDecrypt; pos++) {
        if ((pos & 15) == 0) {
            std::memset(ctrBlock, 0, sizeof(ctrBlock));
            g_AesCtr_Code(aes, ctrBlock, 1);
        }
        encData[pos] ^= ctrBlock[pos & 15];
    }

    return true;
}

struct ZipEntry {
    std::string name;
    std::string rawName;
    bool nameIsUnicode = false;
    UInt64 packedSize, unpackSize;
    UInt32 crc32;
    UInt16 method, flags;
    UInt64 localOffset;
    bool isDir;
    std::optional<FileTime> mtime;
};

class ZipReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    std::vector<ZipEntry> _entries;
    UInt64 _fileSize;
    std::string _password;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        for (UInt32 i = 0; i < numProps; ++i) {
            if (names && names[i] == "password") {
                if (auto s = std::get_if<std::string>(&values[i])) {
                    _password = *s;
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
        }
        return {};
    }

    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        _entries.clear();
        _stream = std::move(stream);
        auto sz = _stream->size();
        if (!sz)
            return ErrorCode::NoArchive;
        _fileSize = sz.value();
        if (!findAndParseEocd())
            return ErrorCode::NoArchive;
        return {};
    }

    auto close() -> void override {
        _stream.reset();
        _entries.clear();
    }
    auto numItems() const -> UInt32 override { return (UInt32)_entries.size(); }

    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index >= _entries.size())
            return ErrorCode::InvalidArg;
        auto& e = _entries[index];
        ArchiveItem ai;
        ai.name = e.name;
        ai.rawName = e.rawName;
        ai.nameIsUnicode = e.nameIsUnicode;
        ai.size = e.unpackSize;
        ai.packedSize = e.packedSize;
        ai.isDir = e.isDir;
        ai.crc = e.crc32;
        ai.encrypted = (e.flags & 1) != 0;
        ai.mTime = e.mtime;
        return ai;
    }

    auto extract(const UInt32* indices, UInt32 num, Int32 testMode, IArchiveExtractCallback* cb)
        -> VoidResult override {
        bool all = (num == 0xFFFFFFFF);
        if (all)
            num = (UInt32)_entries.size();

        for (UInt32 i = 0; i < num; i++) {
            UInt32 idx = all ? i : indices[i];
            if (idx >= _entries.size())
                return ErrorCode::InvalidArg;
            auto& e = _entries[idx];

            std::unique_ptr<io::SequentialWriter> out;
            if (testMode == 0)
                Z7_TRY(cb->getStream(idx, &out, 0));
            if (e.isDir) {
                if (cb)
                    Z7_TRY(cb->setOperationResult(0));
                continue;
            }

            IntegrityWriter checked(out.get());
            if (e.packedSize > 0) {
                Byte lfh[30];
                auto r = _stream->readAt(e.localOffset, lfh, 30);
                if (!r || r.value() < 30)
                    return ErrorCode::DataError;
                if (GetUi32(lfh) != kLocalSig)
                    return ErrorCode::DataError;
                UInt16 nameLen = GetUi16(lfh + 26), extraLen = GetUi16(lfh + 28);
                UInt64 dataStart = e.localOffset + 30 + nameLen + extraLen;

                bool encrypted = (e.flags & 1) != 0;
                if (encrypted && _password.empty())
                    return ErrorCode::WrongPassword;

                // WinZip AES (method 99)
                if (e.method == 99) {
                    std::vector<Byte> extra(extraLen);
                    if (extraLen > 0) {
                        auto er2 = _stream->readAt(e.localOffset + 30 + nameLen, extra.data(), extraLen);
                        if (!er2 || er2.value() < extraLen)
                            return ErrorCode::DataError;
                    }
                    unsigned aesStrength = 0;
                    UInt16 actualMethod = 0;
                    SizeT ep = 0;
                    while (ep + 4 <= extraLen) {
                        UInt16 eid = GetUi16(extra.data() + ep), esz = GetUi16(extra.data() + ep + 2);
                        if (ep + 4 + esz > extraLen)
                            return ErrorCode::DataError;
                        if (eid == 0x9901 && esz >= 7) {
                            aesStrength = extra[ep + 4 + 4];
                            actualMethod = GetUi16(extra.data() + ep + 4 + 5);
                            break;
                        }
                        ep += 4 + esz;
                    }
                    if (aesStrength < 1 || aesStrength > 3)
                        return ErrorCode::DataError;
                    unsigned keySize = 8 + aesStrength * 8;

                    std::vector<Byte> wzData((SizeT)e.packedSize);
                    auto er3 = _stream->readAt(dataStart, wzData.data(), (SizeT)e.packedSize);
                    if (!er3 || er3.value() < e.packedSize)
                        return ErrorCode::DataError;
                    if (e.packedSize < keySize / 2 + 2 + kWzAesMacSize)
                        return ErrorCode::DataError;
                    const Byte* fileMac = wzData.data() + e.packedSize - kWzAesMacSize;

                    if (!wzAesDecrypt((const Byte*)_password.data(), _password.size(), wzData.data(), keySize,
                                      wzData.data(), (SizeT)e.packedSize, fileMac))
                        return ErrorCode::WrongPassword;

                    unsigned saltSize = keySize / 2;
                    SizeT compOffset = saltSize + kWzAesPwdVerifSize;
                    SizeT compSize = (SizeT)e.packedSize - compOffset - kWzAesMacSize;

                    if (actualMethod == 0) {
                        Z7_TRY(checked.writeExact(wzData.data() + compOffset, compSize));
                    } else if (actualMethod == 8 || actualMethod == 9) {
                        UInt32 decId = (actualMethod == 8) ? 0x40108 : 0x40109;
                        auto decoder = core::CodecRegistry::instance().createDecoder(decId);
                        if (!decoder)
                            return ErrorCode::NotImplemented;
                        lib7z::io::MemoryReader mr(wzData.data() + compOffset, compSize);
                        Z7_TRY(decoder->code(mr, checked, compSize, e.unpackSize, cb));
                    } else {
                        return ErrorCode::NotImplemented;
                    }
                    if (checked.size() != e.unpackSize || (e.crc32 && checked.crc() != e.crc32))
                        return ErrorCode::CRCError;
                    if (cb)
                        Z7_TRY(cb->setOperationResult(0));
                    continue;
                }

                // Traditional PKWARE encryption
                if (encrypted && e.packedSize < 12)
                    return ErrorCode::DataError;
                UInt64 skipEncHeader = encrypted ? 12 : 0;
                UInt64 compressedSize = e.packedSize - skipEncHeader;
                UInt64 dataOffset = dataStart + skipEncHeader;
                std::vector<Byte> encryptedData;

                if (encrypted) {
                    encryptedData.resize((SizeT)e.packedSize);
                    auto er = _stream->readAt(dataStart, encryptedData.data(), (SizeT)e.packedSize);
                    if (!er || er.value() < e.packedSize)
                        return ErrorCode::DataError;
                    zipCryptoTransform(encryptedData.data(), encryptedData.size(), _password);
                    if (encryptedData.size() < 12)
                        return ErrorCode::DataError;
                    Byte check = (e.flags & 8) ? lfh[11] : (Byte)(e.crc32 >> 24);
                    if (encryptedData[11] != check)
                        return ErrorCode::WrongPassword;
                    dataOffset = 0;
                    compressedSize = encryptedData.size() - 12;
                }

                if (e.method == 0) {
                    if (encrypted)
                        Z7_TRY(checked.writeExact(encryptedData.data() + 12, compressedSize));
                    else
                        Z7_TRY(copyData(dataOffset, compressedSize, checked));
                } else if (e.method == 1 || e.method == 6 || e.method == 8 || e.method == 9 || e.method == 12 ||
                           e.method == 14) {
                    UInt32 decoderId = (e.method == 1)    ? 0x40102 // Shrink
                                       : (e.method == 6)  ? 0x40106 // Implode
                                       : (e.method == 8)  ? 0x40108
                                       : (e.method == 9)  ? 0x40109
                                       : (e.method == 12) ? 0x40202
                                                          : 0x30101;
                    auto decoder = core::CodecRegistry::instance().createDecoder(decoderId);
                    if (!decoder)
                        return ErrorCode::NotImplemented;
                    Z7_TRY(decompressSegment(*decoder, e.method, encrypted ? (encryptedData.data() + 12) : nullptr,
                                             encrypted ? compressedSize : 0, dataOffset, compressedSize, e.unpackSize,
                                             testMode, &checked, encrypted, cb));
                } else {
                    return ErrorCode::NotImplemented;
                }
            }
            if (checked.size() != e.unpackSize || checked.crc() != e.crc32)
                return ErrorCode::CRCError;
            if (cb)
                Z7_TRY(cb->setOperationResult(0));
        }
        return {};
    }

  private:
    bool findAndParseEocd() {
        UInt64 searchSize = std::min<UInt64>(_fileSize, kEocdMaxComment + kEocdMinSize);
        if (searchSize < kEocdMinSize)
            return false;
        UInt64 searchStart = _fileSize - searchSize;
        std::vector<Byte> buffer((SizeT)searchSize);
        auto result = _stream->readAt(searchStart, buffer.data(), buffer.size());
        if (!result || result.value() != buffer.size())
            return false;
        for (Int64 position = (Int64)searchSize - kEocdMinSize; position >= 0; --position) {
            const Byte* end = buffer.data() + position;
            if (GetUi32(end) != kEocdSig)
                continue;
            UInt64 endPosition = searchStart + (UInt64)position;
            if (GetUi16(end + 20) != _fileSize - endPosition - kEocdMinSize)
                continue;
            if (GetUi16(end + 4) || GetUi16(end + 6))
                continue;
            UInt16 count = GetUi16(end + 10);
            UInt32 size = GetUi32(end + 12), offset = GetUi32(end + 16);
            if (count == 0xFFFF || offset == 0xFFFFFFFF || size == 0xFFFFFFFF)
                return parseZip64Eocd(endPosition);
            if (GetUi16(end + 8) != count || (UInt64)offset + size != endPosition)
                continue;
            return parseCentralDirectory(offset, count, endPosition);
        }
        return false;
    }

    bool parseZip64Eocd(UInt64 endPosition) {
        if (endPosition < 20)
            return false;
        Byte locator[20];
        auto result = _stream->readAt(endPosition - 20, locator, sizeof(locator));
        if (!result || result.value() != sizeof(locator) || GetUi32(locator) != kZip64LocatorSig ||
            GetUi32(locator + 4) || GetUi32(locator + 16) != 1)
            return false;
        UInt64 recordPosition = GetUi64(locator + 8);
        if (recordPosition > endPosition - 20 || endPosition - 20 - recordPosition < 56)
            return false;
        Byte record[56];
        result = _stream->readAt(recordPosition, record, sizeof(record));
        if (!result || result.value() != sizeof(record) || GetUi32(record) != kZip64EocdSig ||
            GetUi64(record + 4) < 44 || GetUi64(record + 4) > endPosition - 20 - recordPosition - 12 ||
            GetUi32(record + 16) || GetUi32(record + 20))
            return false;
        UInt64 count = GetUi64(record + 32), offset = GetUi64(record + 48), size = GetUi64(record + 40);
        if (GetUi64(record + 24) != count || offset > recordPosition || size != recordPosition - offset)
            return false;
        return parseCentralDirectory(offset, count, recordPosition);
    }

    bool parseCentralDirectory(UInt64 cdOffset, UInt64 totalEntries, UInt64 centralEnd) {
        if (totalEntries > UINT32_MAX || totalEntries > _fileSize / 46)
            return false;
        for (UInt64 i = 0; i < totalEntries; i++) {
            Byte cd[46];
            auto r = _stream->readAt(cdOffset, cd, 46);
            if (!r || r.value() < 46)
                break;
            if (GetUi32(cd) != kCentralSig)
                break;
            ZipEntry e;
            e.method = GetUi16(cd + 10);
            e.flags = GetUi16(cd + 8);
            e.crc32 = GetUi32(cd + 16);
            e.packedSize = GetUi32(cd + 20);
            e.unpackSize = GetUi32(cd + 24);
            UInt16 nameLen = GetUi16(cd + 28), extraLen = GetUi16(cd + 30), commentLen = GetUi16(cd + 32);
            e.localOffset = GetUi32(cd + 42);
            e.mtime = time::fromDos(GetUi16(cd + 14), GetUi16(cd + 12));

            if (cdOffset > centralEnd || (UInt64)46 + nameLen + extraLen + commentLen > centralEnd - cdOffset)
                return false;
            std::vector<Byte> nameBuf(nameLen), extra(extraLen);
            r = _stream->readAt(cdOffset + 46, nameBuf.data(), nameLen);
            if (!r || r.value() != nameLen)
                return false;
            e.name.assign(reinterpret_cast<const char*>(nameBuf.data()), nameLen);
            e.rawName = e.name;
            r = _stream->readAt(cdOffset + 46 + nameLen, extra.data(), extraLen);
            if (!r || r.value() != extraLen)
                return false;
            bool unicodeName = (e.flags & 0x800) != 0;
            for (SizeT offset = 0; offset + 4 <= extra.size();) {
                UInt16 id = GetUi16(extra.data() + offset), size = GetUi16(extra.data() + offset + 2);
                offset += 4;
                if (size > extra.size() - offset)
                    return false;
                const Byte* field = extra.data() + offset;
                if (id == 1) {
                    SizeT position = 0;
                    auto read64 = [&](UInt64& value) {
                        if (value != 0xFFFFFFFF)
                            return true;
                        if (size - position < 8)
                            return false;
                        value = GetUi64(field + position);
                        position += 8;
                        return true;
                    };
                    if (!read64(e.unpackSize) || !read64(e.packedSize) || !read64(e.localOffset))
                        return false;
                } else if (id == 0x000A && size >= 32 && GetUi16(field + 4) == 1 && GetUi16(field + 6) >= 24) {
                    e.mtime = time::fromNtfs(GetUi64(field + 8));
                } else if (id == 0x5455 && size >= 5 && (field[0] & 1)) {
                    e.mtime =
                        time::fromNtfs(((UInt64)GetUi32(field + 1) + time::kUnixEpochSeconds) * time::kTicksPerSecond);
                } else if (id == 0x7075 && size >= 5 && field[0] == 1 && !(e.flags & 0x800)) {
                    CrcGenerateTable();
                    if (GetUi32(field + 1) == CrcCalc(nameBuf.data(), nameBuf.size())) {
                        e.name.assign(reinterpret_cast<const char*>(field + 5), size - 5);
                        unicodeName = true;
                    }
                }
                offset += size;
            }
            if (!unicodeName)
                e.name = text::cp437ToUtf8(e.name);
            e.nameIsUnicode = unicodeName;
            e.isDir = !e.name.empty() && (e.name.back() == '/' || e.name.back() == '\\');
            _entries.push_back(std::move(e));
            cdOffset += 46 + nameLen + extraLen + commentLen;
        }
        return _entries.size() == totalEntries;
    }

    auto copyData(UInt64 offset, UInt64 size, io::SequentialWriter& out) -> VoidResult {
        Byte buf[65536];
        UInt64 remaining = size;
        while (remaining > 0) {
            SizeT chunk = (SizeT)std::min(remaining, UInt64(sizeof(buf)));
            auto r = _stream->readAt(offset, buf, chunk);
            if (!r || r.value() < chunk)
                return ErrorCode::DataError;
            Z7_TRY(out.writeExact(buf, chunk));
            offset += chunk;
            remaining -= chunk;
        }
        return {};
    }

    auto decompressSegment(codec::ICoder& decoder, UInt16 method, const Byte* encryptedData, SizeT encryptedSize,
                           UInt64 dataOffset, UInt64 dataSize, UInt64 unpackSize, Int32, io::SequentialWriter* out,
                           bool, codec::IProgress* progress) -> VoidResult {
        std::vector<Byte> compressed;
        if (encryptedData) {
            compressed.assign(encryptedData, encryptedData + encryptedSize);
        } else {
            compressed.resize((size_t)dataSize);
            auto r = _stream->readAt(dataOffset, compressed.data(), (SizeT)dataSize);
            if (!r || r.value() < dataSize)
                return ErrorCode::DataError;
        }
        if (!out)
            return {};
        // ZIP's LZMA method prepends version and a length-delimited properties block.
        if (method == 14) {
            if (compressed.size() < 4)
                return ErrorCode::DataError;
            UInt16 properties = GetUi16(compressed.data() + 2);
            if (properties > compressed.size() - 4)
                return ErrorCode::DataError;
            Z7_TRY(decoder.setDecoderProperties(compressed.data() + 4, properties));
            compressed.erase(compressed.begin(), compressed.begin() + 4 + properties);
        }
        lib7z::io::MemoryReader memIn(compressed.data(), compressed.size());
        return decoder.code(memIn, *out, compressed.size(), unpackSize, progress);
    }
};

static struct ZipReg {
    ZipReg() {
        RegisterReadOnlyHandler(
            "Zip", {"zip", "z01", "zipx", "jar", "xpi", "odt", "ods", "docx", "xlsx", "epub", "ipa", "apk", "appx"},
            {'P', 'K', 0x03, 0x04}, 0, 1 << 4, [] { return std::make_unique<ZipReader>(); });
    }
} g_zipReg;

} // namespace
} // namespace lib7z::archive
void __zip_handler_anchor() {}
