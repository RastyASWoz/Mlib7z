// ZipHandler.cpp — ZIP archive handler (full EOCD + Central Directory + extract)
// Replaces: CPP/7zip/Archive/Zip/ZipHandler.cpp + ZipIn.cpp
// Supports: Store(0), Deflate(8), Deflate64(9), BZip2(12), LZMA(14)
//           PKWARE encryption + WinZip AES (99)

#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/SubStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"
#include "../ParallelExtract.h"
#include "../CryptoInit.h"
#include "7zCrc.h"
#include "Aes.h"
#include "Sha1.h"
#include "ZipDirectory.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace lib7z::archive {
namespace {

static constexpr UInt32 kLocalSig = 0x04034B50;
static constexpr UInt32 kCentralSig = 0x02014B50;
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
class ZipCryptoReader : public io::SequentialReader {
    io::SequentialReader& _input;
    UInt32 _key0, _key1, _key2;

  public:
    ZipCryptoReader(io::SequentialReader& input, const std::string& password) : _input(input) {
        zipCryptoInitKeys(password, _key0, _key1, _key2);
    }

    auto read(Byte* data, SizeT size) -> Result<SizeT> override {
        auto result = _input.read(data, size);
        if (!result)
            return result.error();
        for (SizeT i = 0; i < result.value(); ++i) {
            data[i] ^= zipCryptoDecryptByte(_key2);
            zipCryptoUpdate(_key0, _key1, _key2, data[i]);
        }
        return result;
    }
};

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
    prepareArchiveCrypto();
    unsigned saltSize = keySize / 2;
    Byte dk[64 + 2];
    wzAesPbkdf2(pwd, pwdLen, salt, saltSize, dk, 2 * keySize + kWzAesPwdVerifSize);
    for (unsigned j = 0; j < kWzAesPwdVerifSize; j++)
        if (data[saltSize + j] != dk[2 * keySize + j])
            return false;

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
    alignas(16) Byte ks[65536];
    for (SizeT pos = 0; pos < toDecrypt;) {
        const SizeT count = std::min(toDecrypt - pos, sizeof(ks));
        const SizeT blocks = (count + 15) / 16;
        std::memset(ks, 0, blocks * 16);
        g_AesCtr_Code(aes, ks, blocks);
        for (SizeT i = 0; i < count; ++i)
            encData[pos + i] ^= ks[i];
        pos += count;
    }

    return true;
}

// Authenticate and decrypt in bounded chunks; never retain an entire AES entry.
class WzAesReader : public io::SequentialReader {
    io::SequentialReader& _input;
    UInt64 _remaining = 0;
    CSha1 _inner{}, _outer{};
    UInt32 _aesStorage[AES_NUM_IVMRK_WORDS + 8]{};
    Byte _keyStream[65536 + 15];
    SizeT _keyPosition = 0, _keySize = 0;
    UInt32* aes() { return reinterpret_cast<UInt32*>((reinterpret_cast<uintptr_t>(_aesStorage) + 15) & ~uintptr_t{15}); }
    Byte* keyStream() { return reinterpret_cast<Byte*>((reinterpret_cast<uintptr_t>(_keyStream) + 15) & ~uintptr_t{15}); }
  public:
    explicit WzAesReader(io::SequentialReader& input) : _input(input) {}
    auto initialize(const std::string& password, unsigned strength, UInt64 packedSize) -> VoidResult {
        prepareArchiveCrypto();
        const unsigned keySize = 8 + strength * 8, saltSize = keySize / 2;
        if (packedSize < saltSize + kWzAesPwdVerifSize + kWzAesMacSize) return ErrorCode::DataError;
        Byte header[18], derived[66];
        Z7_TRY(_input.readExact(header, saltSize + kWzAesPwdVerifSize));
        wzAesPbkdf2(reinterpret_cast<const Byte*>(password.data()), password.size(), header, saltSize,
                    derived, 2 * keySize + kWzAesPwdVerifSize);
        if (std::memcmp(header + saltSize, derived + 2 * keySize, kWzAesPwdVerifSize))
            return ErrorCode::WrongPassword;
        Aes_SetKey_Enc(aes() + 4, derived, keySize);
        Byte innerPad[64], outerPad[64];
        for (unsigned i = 0; i < 64; ++i) {
            const Byte value = i < keySize ? derived[keySize + i] : 0;
            innerPad[i] = value ^ 0x36;
            outerPad[i] = value ^ 0x5C;
        }
        Sha1_Init(&_inner);
        Sha1_Update(&_inner, innerPad, sizeof(innerPad));
        Sha1_Init(&_outer);
        Sha1_Update(&_outer, outerPad, sizeof(outerPad));
        _remaining = packedSize - saltSize - kWzAesPwdVerifSize - kWzAesMacSize;
        return {};
    }
    UInt64 remaining() const { return _remaining; }
    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        const SizeT count = (SizeT)std::min<UInt64>(size, _remaining);
        if (!count) return SizeT{0};
        auto result = _input.read(bytes, count);
        if (!result) return result.error();
        if (!result.value()) return ErrorCode::UnexpectedEnd;
        Sha1_Update(&_inner, bytes, result.value());
        for (SizeT done = 0; done < result.value();) {
            if (_keyPosition == _keySize) {
                _keyPosition = 0;
                _keySize = std::min<SizeT>(65536, (result.value() - done + 15) & ~SizeT{15});
                std::memset(keyStream(), 0, _keySize);
                g_AesCtr_Code(aes(), keyStream(), _keySize / 16);
            }
            const SizeT chunk = std::min(result.value() - done, _keySize - _keyPosition);
            for (SizeT i = 0; i < chunk; ++i) bytes[done + i] ^= keyStream()[_keyPosition + i];
            _keyPosition += chunk;
            done += chunk;
        }
        _remaining -= result.value();
        return result;
    }
    auto verify(codec::IProgress* progress) -> VoidResult {
        Byte buffer[65536];
        while (_remaining) {
            if (progress && !progress->onProgress(nullptr, nullptr)) return ErrorCode::ProgressAbort;
            auto result = read(buffer, sizeof(buffer));
            if (!result) return result.error();
        }
        Byte digest[20], mac[kWzAesMacSize];
        Sha1_Final(&_inner, digest);
        Sha1_Update(&_outer, digest, sizeof(digest));
        Sha1_Final(&_outer, digest);
        Z7_TRY(_input.readExact(mac, sizeof(mac)));
        return std::memcmp(digest, mac, sizeof(mac)) ? VoidResult{ErrorCode::WrongPassword} : VoidResult{};
    }
};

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
    UInt32 _threads = 0;
    std::mutex _readMutex;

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
            if (names && names[i] == "mt") {
                if (auto v = std::get_if<UInt32>(&values[i])) {
                    _threads = *v;
                    continue;
                }
                if (auto b = std::get_if<bool>(&values[i])) {
                    _threads = *b ? 0 : 1;
                    continue;
                }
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

        const UInt32 threads = _threads > 0 ? _threads : std::max(1u, std::thread::hardware_concurrency());
        constexpr UInt64 kMaxParallelItemBytes = UInt64{16} << 20;
        constexpr UInt64 kMaxParallelBatchBytes = UInt64{64} << 20;

        auto isParallelCandidate = [&](UInt32 idx) -> bool {
            if (idx >= _entries.size())
                return false;
            const auto& e = _entries[idx];
            if (e.isDir || e.packedSize == 0 || e.packedSize > kMaxParallelItemBytes)
                return false;
            if (testMode == 0 && e.unpackSize > kMaxParallelItemBytes)
                return false;
            return e.method == 0 || e.method == 1 || e.method == 6 || e.method == 8 || e.method == 9 ||
                   e.method == 12 || e.method == 14 || e.method == 99;
        };

        for (UInt32 i = 0; i < num;) {
            UInt32 idx = all ? i : indices[i];
            if (idx >= _entries.size())
                return ErrorCode::InvalidArg;

            // Large Store/Deflate entries use bounded streaming, including
            // traditional encryption. Other methods retain their existing path.
            auto* concurrent = IArchiveConcurrentExtractCallback::find(cb);
            auto streamingCandidate = [&](UInt32 index) {
                if (index >= _entries.size()) return false;
                const auto& entry = _entries[index];
                return !entry.isDir && entry.packedSize &&
                       (entry.method == 0 || entry.method == 8 || entry.method == 9 || entry.method == 99);
            };
            if (threads > 1 && (testMode || concurrent) && streamingCandidate(idx) &&
                (_entries[idx].packedSize > kMaxParallelItemBytes || _entries[idx].unpackSize > kMaxParallelItemBytes)) {
                std::vector<UInt32> batch;
                for (UInt32 scan = i; scan < num && batch.size() < std::min(threads, 8u); ++scan) {
                    UInt32 next = all ? scan : indices[scan];
                    if (!streamingCandidate(next)) break;
                    batch.push_back(next);
                }
                if (batch.size() > 1 && (testMode || concurrent->supportsConcurrentExtract(batch.data(), (UInt32)batch.size()))) {
                    prepareArchiveCrypto();
                    Z7_TRY(extractParallelBatch(batch, testMode, cb,
                        [&](UInt32 index, io::SequentialWriter* output, codec::IProgress* progress) {
                            auto input = independentExtractReader(*_stream);
                            LockedExtractReader fallback(*_stream, _readMutex);
                            return extractSingleEntry(index, testMode, nullptr, input ? input.get() : &fallback, output, progress);
                        }));
                    i += (UInt32)batch.size();
                    continue;
                }
            }

            // Parallel multi-file batch decode when >= 2 bounded entries follow consecutively.
            if (threads > 1 && i + 1 < num && isParallelCandidate(idx)) {
                struct ParallelJob {
                    UInt32 index = 0;
                    const ZipEntry* entry = nullptr;
                    Byte lfhTimeHi = 0;
                    unsigned aesStrength = 0;
                    UInt16 wzActualMethod = 0;
                    std::vector<Byte> packed;
                    std::vector<Byte> unpacked;
                    VoidResult result;
                };
                const size_t maxJobs = std::min<size_t>(threads, 8u);
                std::vector<ParallelJob> jobs;
                jobs.reserve(maxJobs);
                UInt64 batchBytes = 0;
                UInt32 scan = i;
                while (scan < num && jobs.size() < maxJobs) {
                    const UInt32 cIdx = all ? scan : indices[scan];
                    if (!isParallelCandidate(cIdx))
                        break;
                    const auto& ce = _entries[cIdx];
                    const UInt64 itemFootprint = ce.packedSize + (testMode == 0 ? ce.unpackSize : 0);
                    if (!jobs.empty() && batchBytes + itemFootprint > kMaxParallelBatchBytes)
                        break;
                    if ((ce.flags & 1) != 0 && _password.empty())
                        return ErrorCode::WrongPassword;

                    Byte lfh[30];
                    auto r = _stream->readAt(ce.localOffset, lfh, 30);
                    if (!r || r.value() < 30 || GetUi32(lfh) != kLocalSig)
                        return ErrorCode::DataError;
                    const UInt16 nameLen = GetUi16(lfh + 26), extraLen = GetUi16(lfh + 28);
                    const UInt64 dataStart = ce.localOffset + 30 + nameLen + extraLen;
                    if (dataStart > _fileSize || ce.packedSize > _fileSize - dataStart)
                        return ErrorCode::DataError;

                    ParallelJob job;
                    job.index = cIdx;
                    job.entry = &ce;
                    job.lfhTimeHi = lfh[11];
                    if (ce.method == 99) {
                        std::vector<Byte> extra(extraLen);
                        if (extraLen > 0) {
                            auto er2 = _stream->readAt(ce.localOffset + 30 + nameLen, extra.data(), extraLen);
                            if (!er2 || er2.value() < extraLen)
                                return ErrorCode::DataError;
                        }
                        SizeT ep = 0;
                        while (ep + 4 <= extraLen) {
                            const UInt16 eid = GetUi16(extra.data() + ep), esz = GetUi16(extra.data() + ep + 2);
                            if (ep + 4 + esz > extraLen)
                                return ErrorCode::DataError;
                            if (eid == 0x9901 && esz >= 7) {
                                job.aesStrength = extra[ep + 4 + 4];
                                job.wzActualMethod = GetUi16(extra.data() + ep + 4 + 5);
                                break;
                            }
                            ep += 4 + esz;
                        }
                        if (job.aesStrength < 1 || job.aesStrength > 3)
                            return ErrorCode::DataError;
                    }
                    job.packed.resize(static_cast<SizeT>(ce.packedSize));
                    auto er3 = _stream->readAt(dataStart, job.packed.data(), job.packed.size());
                    if (!er3 || er3.value() < job.packed.size())
                        return ErrorCode::DataError;
                    batchBytes += itemFootprint;
                    jobs.push_back(std::move(job));
                    ++scan;
                }

                if (jobs.size() >= 2) {
                    static const bool crcInit = [] {
                        CrcGenerateTable();
                        return true;
                    }();
                    (void)crcInit;
                    prepareArchiveCrypto();

                    std::atomic<size_t> next{0};
                    const size_t workers = std::min<size_t>(jobs.size(), threads);
                    std::vector<std::thread> pool;
                    pool.reserve(workers);
                    for (size_t w = 0; w < workers; ++w) {
                        pool.emplace_back([&]() {
                            for (;;) {
                                const size_t j = next.fetch_add(1, std::memory_order_relaxed);
                                if (j >= jobs.size())
                                    break;
                                auto& job = jobs[j];
                                job.result = decodeBufferedEntry(*job.entry, job.packed, job.lfhTimeHi,
                                                                 job.aesStrength, job.wzActualMethod, testMode == 0,
                                                                 job.unpacked);
                            }
                        });
                    }
                    for (auto& t : pool)
                        t.join();

                    for (auto& job : jobs) {
                        std::unique_ptr<io::SequentialWriter> out;
                        if (testMode == 0)
                            Z7_TRY(cb->getStream(job.index, &out, 0));
                        if (!job.result)
                            return job.result.error();
                        if (out && !job.unpacked.empty())
                            Z7_TRY(out->writeExact(job.unpacked.data(), job.unpacked.size()));
                        if (cb)
                            Z7_TRY(cb->setOperationResult(0));
                        std::vector<Byte>().swap(job.unpacked);
                        std::vector<Byte>().swap(job.packed);
                    }
                    i = scan;
                    continue;
                }
            }

            Z7_TRY(extractSingleEntry(idx, testMode, cb));
            ++i;
        }
        return {};
    }

  private:
    auto decodeBufferedEntry(const ZipEntry& e, std::vector<Byte>& packed, Byte lfhTimeHi, unsigned aesStrength,
                             UInt16 wzActualMethod, bool keepOutput, std::vector<Byte>& outBytes) const -> VoidResult {
        io::MemoryWriter memOut(keepOutput ? static_cast<size_t>(e.unpackSize) : 0);
        IntegrityWriter checked(keepOutput ? static_cast<io::SequentialWriter*>(&memOut) : nullptr);

        if (e.method == 99) {
            const unsigned keySize = 8 + aesStrength * 8;
            if (packed.size() < keySize / 2 + 2 + kWzAesMacSize)
                return ErrorCode::DataError;
            const Byte* fileMac = packed.data() + packed.size() - kWzAesMacSize;
            if (!wzAesDecrypt(reinterpret_cast<const Byte*>(_password.data()), _password.size(), packed.data(),
                              keySize, packed.data(), packed.size(), fileMac))
                return ErrorCode::WrongPassword;

            const unsigned saltSize = keySize / 2;
            const SizeT compOffset = saltSize + kWzAesPwdVerifSize;
            const SizeT compSize = packed.size() - compOffset - kWzAesMacSize;

            if (wzActualMethod == 0) {
                Z7_TRY(checked.writeExact(packed.data() + compOffset, compSize));
            } else if (wzActualMethod == 8 || wzActualMethod == 9) {
                const UInt32 decId = (wzActualMethod == 8) ? 0x40108 : 0x40109;
                auto decoder = core::CodecRegistry::instance().createDecoder(decId);
                if (!decoder)
                    return ErrorCode::NotImplemented;
                io::MemoryReader mr(packed.data() + compOffset, compSize);
                Z7_TRY(decoder->code(mr, checked, compSize, e.unpackSize, nullptr));
            } else {
                return ErrorCode::NotImplemented;
            }
            if (checked.size() != e.unpackSize || (e.crc32 && checked.crc() != e.crc32))
                return ErrorCode::CRCError;
            if (keepOutput)
                outBytes = memOut.takeBuffer();
            return {};
        }

        io::MemoryReader memIn(packed);
        io::SequentialReader* input = &memIn;
        UInt64 compressedSize = packed.size();
        std::optional<ZipCryptoReader> crypto;
        if ((e.flags & 1) != 0) {
            Byte header[12];
            if (compressedSize < sizeof(header))
                return ErrorCode::DataError;
            crypto.emplace(memIn, _password);
            Z7_TRY(crypto->readExact(header, sizeof(header)));
            const Byte check = (e.flags & 8) ? lfhTimeHi : static_cast<Byte>(e.crc32 >> 24);
            if (header[11] != check)
                return ErrorCode::WrongPassword;
            input = &*crypto;
            compressedSize -= sizeof(header);
        }

        if (e.method == 0) {
            Z7_TRY(copyData(*input, compressedSize, checked));
        } else {
            const UInt32 decoderId = (e.method == 1)    ? 0x40102
                                     : (e.method == 6)  ? 0x40106
                                     : (e.method == 8)  ? 0x40108
                                     : (e.method == 9)  ? 0x40109
                                     : (e.method == 12) ? 0x40202
                                                        : 0x30101;
            auto decoder = core::CodecRegistry::instance().createDecoder(decoderId);
            if (!decoder)
                return ErrorCode::NotImplemented;
            Z7_TRY(decompressSegment(*decoder, e.method, *input, compressedSize, e.unpackSize, checked, nullptr));
        }
        if (checked.size() != e.unpackSize || checked.crc() != e.crc32)
            return ErrorCode::CRCError;
        if (keepOutput)
            outBytes = memOut.takeBuffer();
        return {};
    }

    auto extractSingleEntry(UInt32 idx, Int32 testMode, IArchiveExtractCallback* cb,
                            io::RandomAccessReader* source = nullptr, io::SequentialWriter* destination = nullptr,
                            codec::IProgress* parallelProgress = nullptr) -> VoidResult {
        auto& e = _entries[idx];
        auto& stream = source ? *source : *_stream;
        codec::IProgress* progress = parallelProgress ? parallelProgress : cb;

        std::unique_ptr<io::SequentialWriter> out;
        if (testMode == 0 && !source)
            Z7_TRY(cb->getStream(idx, &out, 0));
        if (e.isDir) {
            if (cb)
                Z7_TRY(cb->setOperationResult(0));
            return {};
        }

        IntegrityWriter checked(source ? destination : out.get());
        if (e.packedSize > 0) {
            Byte lfh[30];
            auto r = stream.readAt(e.localOffset, lfh, 30);
            if (!r || r.value() < 30)
                return ErrorCode::DataError;
            if (GetUi32(lfh) != kLocalSig)
                return ErrorCode::DataError;
            UInt16 nameLen = GetUi16(lfh + 26), extraLen = GetUi16(lfh + 28);
            UInt64 dataStart = e.localOffset + 30 + nameLen + extraLen;
            if (dataStart > _fileSize || e.packedSize > _fileSize - dataStart)
                return ErrorCode::DataError;

            bool encrypted = (e.flags & 1) != 0;
            if (encrypted && _password.empty())
                return ErrorCode::WrongPassword;

            // WinZip AES (method 99)
            if (e.method == 99) {
                std::vector<Byte> extra(extraLen);
                if (extraLen > 0) {
                    auto er2 = stream.readAt(e.localOffset + 30 + nameLen, extra.data(), extraLen);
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
                io::SubReader segment(stream, dataStart, e.packedSize);
                WzAesReader decrypted(segment);
                Z7_TRY(decrypted.initialize(_password, aesStrength, e.packedSize));
                const UInt64 compSize = decrypted.remaining();

                if (actualMethod == 0) {
                    Z7_TRY(copyData(decrypted, compSize, checked, progress));
                } else if (actualMethod == 8 || actualMethod == 9) {
                    UInt32 decId = (actualMethod == 8) ? 0x40108 : 0x40109;
                    auto decoder = core::CodecRegistry::instance().createDecoder(decId);
                    if (!decoder)
                        return ErrorCode::NotImplemented;
                    Z7_TRY(decoder->code(decrypted, checked, compSize, e.unpackSize, progress));
                } else {
                    return ErrorCode::NotImplemented;
                }
                Z7_TRY(decrypted.verify(progress));
                if (checked.size() != e.unpackSize || (e.crc32 && checked.crc() != e.crc32))
                    return ErrorCode::CRCError;
                if (cb)
                    Z7_TRY(cb->setOperationResult(0));
                return {};
            }

            io::SubReader segment(stream, dataStart, e.packedSize);
            io::SequentialReader* input = &segment;
            UInt64 compressedSize = e.packedSize;
            std::optional<ZipCryptoReader> crypto;
            if (encrypted) {
                Byte header[12];
                if (compressedSize < sizeof(header))
                    return ErrorCode::DataError;
                crypto.emplace(segment, _password);
                Z7_TRY(crypto->readExact(header, sizeof(header)));
                Byte check = (e.flags & 8) ? lfh[11] : (Byte)(e.crc32 >> 24);
                if (header[11] != check)
                    return ErrorCode::WrongPassword;
                input = &*crypto;
                compressedSize -= sizeof(header);
            }

            if (e.method == 0) {
                Z7_TRY(copyData(*input, compressedSize, checked, progress));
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
                Z7_TRY(decompressSegment(*decoder, e.method, *input, compressedSize, e.unpackSize, checked, progress));
            } else {
                return ErrorCode::NotImplemented;
            }
        }
        if (checked.size() != e.unpackSize || checked.crc() != e.crc32)
            return ErrorCode::CRCError;
        if (cb)
            Z7_TRY(cb->setOperationResult(0));
        return {};
    }
    bool findAndParseEocd() {
        auto directory = detail::findZipDirectory(*_stream, _fileSize);
        if (!directory)
            return false;
        return parseCentralDirectory(directory->offset, directory->count, directory->end, directory->baseOffset);
    }

    bool parseCentralDirectory(UInt64 cdOffset, UInt64 totalEntries, UInt64 centralEnd, UInt64 baseOffset) {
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
            UInt64 disk = GetUi16(cd + 34);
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
                    if (disk == UINT16_MAX) {
                        if (size - position < 4) return false;
                        disk = GetUi32(field + position);
                    }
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
            const auto mapped = detail::zipVolumeOffset(*_stream, disk, e.localOffset);
            if (!mapped) return false;
            e.localOffset = *mapped + baseOffset;
            if (!unicodeName)
                e.name = text::cp437ToUtf8(e.name);
            e.nameIsUnicode = unicodeName;
            e.isDir = !e.name.empty() && (e.name.back() == '/' || e.name.back() == '\\');
            _entries.push_back(std::move(e));
            cdOffset += 46 + nameLen + extraLen + commentLen;
        }
        return _entries.size() == totalEntries && cdOffset == centralEnd;
    }

    static auto copyData(io::SequentialReader& input, UInt64 size, io::SequentialWriter& out,
                         codec::IProgress* progress = nullptr) -> VoidResult {
        Byte buf[65536];
        UInt64 remaining = size;
        while (remaining > 0) {
            SizeT chunk = (SizeT)std::min(remaining, UInt64(sizeof(buf)));
            Z7_TRY(input.readExact(buf, chunk));
            Z7_TRY(out.writeExact(buf, chunk));
            remaining -= chunk;
            UInt64 done = size - remaining;
            if (progress && !progress->onProgress(&done, &done)) return ErrorCode::ProgressAbort;
        }
        return {};
    }

    static auto decompressSegment(codec::ICoder& decoder, UInt16 method, io::SequentialReader& input, UInt64 dataSize,
                                  UInt64 unpackSize, io::SequentialWriter& out, codec::IProgress* progress)
        -> VoidResult {
        // ZIP's LZMA method prepends version and a length-delimited properties block.
        if (method == 14) {
            Byte header[4];
            if (dataSize < sizeof(header))
                return ErrorCode::DataError;
            Z7_TRY(input.readExact(header, sizeof(header)));
            dataSize -= sizeof(header);
            UInt16 properties = GetUi16(header + 2);
            if (properties > dataSize)
                return ErrorCode::DataError;
            std::vector<Byte> values(properties);
            Z7_TRY(input.readExact(values.data(), values.size()));
            Z7_TRY(decoder.setDecoderProperties(values.data(), values.size()));
            dataSize -= properties;
        }
        return decoder.code(input, out, dataSize, unpackSize, progress);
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
