// ZipWriter.cpp -- ZIP archive writer (Local Headers + Central Directory + EOCD)
// Supports: Store(0), Deflate(8), WinZip AES-256 encryption, Zip64 extended format
// PKWARE traditional encryption helpers retained as fallback.

#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/text/Encoding.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "../WriterStream.h"
#include "../CryptoInit.h"
#include "../../BoundedWorkers.h"
#include "lib7z/io/MemoryStream.h"
#include "7zCrc.h"
#include "Aes.h"
#include "CpuArch.h"
#include "Sha1.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <future>
#include <random>
#include <string>
#include <thread>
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

static void genSalt(Byte* salt, SizeT size) {
    std::random_device random;
    for (SizeT i = 0; i < size; ++i)
        salt[i] = static_cast<Byte>(random());
}

class ZipEncryptionOutput : public io::SequentialWriter {
    io::SequentialWriter& _out;
    bool _isAes;
    UInt32 _aesStorage[AES_NUM_IVMRK_WORDS + 7];
    UInt32* const _aes = reinterpret_cast<UInt32*>((reinterpret_cast<uintptr_t>(_aesStorage) + 15) & ~uintptr_t{15});
    Byte _ctr[16];
    SizeT _position = sizeof(_ctr);
    Byte _outer[64];
    CSha1 _mac;
    UInt32 _key0 = 0, _key1 = 0, _key2 = 0;

  public:
    ZipEncryptionOutput(io::SequentialWriter& out, bool isAes) : _out(out), _isAes(isAes) {}

    auto start(const std::string& password, UInt32 crc) -> VoidResult {
        if (!_isAes) {
            Byte header[12];
            genSalt(header, sizeof(header));
            header[10] = Byte(crc >> 16);
            header[11] = Byte(crc >> 24);
            zipCryptoInitKeys(password, _key0, _key1, _key2);
            return writeExact(header, sizeof(header));
        }

        prepareArchiveCrypto();
        Byte salt[kWzAesSaltSize];
        genSalt(salt, sizeof(salt));
        Byte dk[2 * kWzAesKeySize + kWzAesPwdVerifSize];
        wzAesPbkdf2(reinterpret_cast<const Byte*>(password.data()), password.size(), salt, sizeof(salt), dk,
                    sizeof(dk));
        Aes_SetKey_Enc(_aes + 4, dk, kWzAesKeySize);
        std::memset(_aes, 0, 16);
        Byte inner[64];
        for (SizeT i = 0; i < sizeof(inner); ++i) {
            const Byte key = i < kWzAesKeySize ? dk[kWzAesKeySize + i] : 0;
            inner[i] = key ^ 0x36;
            _outer[i] = key ^ 0x5C;
        }
        Sha1_Init(&_mac);
        Sha1_Update(&_mac, inner, sizeof(inner));
        Z7_TRY(_out.writeExact(salt, sizeof(salt)));
        return _out.writeExact(dk + 2 * kWzAesKeySize, kWzAesPwdVerifSize);
    }

    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        alignas(16) Byte buffer[64 * 1024];
        for (SizeT offset = 0; offset < size;) {
            const auto count = std::min(sizeof(buffer), size - offset);
            if (_isAes) {
                SizeT i = 0;
                while (i < count && _position < sizeof(_ctr)) {
                    buffer[i] = data[offset + i] ^ _ctr[_position++];
                    ++i;
                }
                // Keep the bulk hardware call aligned even after a partial
                // keystream block was consumed at the start of this write.
                const SizeT full = (count - i) & ~SizeT{15};
                if (full) {
                    std::memcpy(buffer + i, data + offset + i, full);
                    if ((i & 15) == 0)
                        g_AesCtr_Code(_aes, buffer + i, full / 16);
                    else {
                        alignas(16) Byte ks[64 * 1024];
                        std::memset(ks, 0, full);
                        g_AesCtr_Code(_aes, ks, full / 16);
                        for (SizeT j = 0; j < full; ++j)
                            buffer[i + j] ^= ks[j];
                    }
                    i += full;
                }
                if (i < count) {
                    alignas(16) Byte tail[16] = {};
                    g_AesCtr_Code(_aes, tail, 1);
                    std::memcpy(_ctr, tail, sizeof(_ctr));
                    _position = 0;
                    while (i < count) {
                        buffer[i] = data[offset + i] ^ _ctr[_position++];
                        ++i;
                    }
                }
            } else {
                for (SizeT i = 0; i < count; ++i) {
                    const Byte plain = data[offset + i];
                    buffer[i] = plain ^ zipCryptoDecryptByte(_key2);
                    zipCryptoUpdate(_key0, _key1, _key2, plain);
                }
            }
            if (_isAes)
                Sha1_Update(&_mac, buffer, count);
            Z7_TRY(_out.writeExact(buffer, count));
            offset += count;
        }
        return size;
    }

    auto finish() -> VoidResult {
        if (!_isAes)
            return {};
        Byte inner[20], mac[20];
        Sha1_Final(&_mac, inner);
        Sha1_Init(&_mac);
        Sha1_Update(&_mac, _outer, sizeof(_outer));
        Sha1_Update(&_mac, inner, sizeof(inner));
        Sha1_Final(&_mac, mac);
        return _out.writeExact(mac, kWzAesMacSize);
    }
};

// --- Zip entry struct ---
struct ZE {
    std::string name;
    std::string unicodeName;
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
                                    bool central, bool forceSizes = false) {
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
    const bool largePacked = forceSizes || csize >= UINT32_MAX;
    const bool largeUnpacked = forceSizes || usize >= UINT32_MAX;
    const bool largeOffset = central && off >= UINT32_MAX;
    const bool needZip64 = largePacked || largeUnpacked || largeOffset;
    if (needZip64) {
        UInt16 z64size = 0;
        if (largeUnpacked)
            z64size += 8;
        if (largePacked)
            z64size += 8;
        if (largeOffset)
            z64size += 8;
        w16(xtra, 0x0001);
        w16(xtra, z64size);
        if (largeUnpacked)
            w64(xtra, usize);
        if (largePacked)
            w64(xtra, csize);
        if (largeOffset)
            w64(xtra, off);
    }

    return xtra;
}

static void appendUnicodeName(std::vector<Byte>& extra, const ZE& entry) {
    if (entry.unicodeName.empty())
        return;
    w16(extra, 0x7075);
    w16(extra, static_cast<UInt16>(5 + entry.unicodeName.size()));
    extra.push_back(1);
    w32(extra, CrcCalc(entry.name.data(), entry.name.size()));
    extra.insert(extra.end(), entry.unicodeName.begin(), entry.unicodeName.end());
}

static UInt16 entryFlags(const ZE& entry) {
    return UInt16((entry.unicodeName.empty() ? 0x800 : 0) | (entry.encrypted ? 1 : 0));
}

auto writeLocal(io::SequentialWriter& out, const ZE& entry, bool zip64) -> VoidResult {
    auto extra = buildExtra(entry.method, entry.actualMethod, entry.csize, entry.usize, entry.off, false, zip64);
    appendUnicodeName(extra, entry);
    if (extra.size() > UINT16_MAX)
        return ErrorCode::InvalidArg;
    std::vector<Byte> header;
    w32(header, kLocalSig);
    w16(header, zip64 ? 45 : 20);
    w16(header, entryFlags(entry));
    w16(header, entry.method);
    w16(header, entry.dosTime);
    w16(header, entry.dosDate);
    w32(header, entry.method == 99 ? 0 : entry.crc);
    w32(header, zip64 ? UINT32_MAX : UInt32(entry.csize));
    w32(header, zip64 ? UINT32_MAX : UInt32(entry.usize));
    w16(header, UInt16(entry.name.size()));
    w16(header, UInt16(extra.size()));
    header.insert(header.end(), entry.name.begin(), entry.name.end());
    header.insert(header.end(), extra.begin(), extra.end());
    return out.writeExact(header.data(), header.size());
}

class TeeInput : public io::SequentialReader {
    io::SequentialReader& _in;
    io::SequentialWriter& _copy;

  public:
    TeeInput(io::SequentialReader& in, io::SequentialWriter& copy) : _in(in), _copy(copy) {}
    auto read(Byte* data, SizeT size) -> Result<SizeT> override {
        auto result = _in.read(data, size);
        if (!result)
            return result.error();
        Z7_TRY(_copy.writeExact(data, *result));
        return *result;
    }
};

// Enforce the memory bound even if a callback understates its stream size.
class ZipMemoryOutput : public io::MemoryWriter {
  public:
    using io::MemoryWriter::MemoryWriter;
    auto write(const Byte* data, SizeT count) -> Result<SizeT> override {
        constexpr SizeT limit = 4 * 1024 * 1024 + 64 * 1024;
        if (count > limit - size()) return ErrorCode::DataError;
        return io::MemoryWriter::write(data, count);
    }
};

struct ZipWork {
    ZE entry{};
    std::optional<UInt64> expected;
    std::unique_ptr<io::SequentialReader> input;
    TemporaryStream compressed, raw;
    TemporaryStream* payload = nullptr;
    UInt64 payloadSize = 0;
    std::vector<Byte> bytes;
    bool memory = false;
    UInt32 threads = 1;
    std::atomic<UInt64> processed{0}, encoded{0};
};

class ZipWorkerProgress : public codec::IProgress {
    ZipWork& _work;
    const std::atomic<bool>& _stop;

  public:
    ZipWorkerProgress(ZipWork& work, const std::atomic<bool>& stop) : _work(work), _stop(stop) {}
    auto onProgress(const UInt64* in, const UInt64* out) -> bool override {
        if (in)
            _work.processed = *in;
        if (out)
            _work.encoded = *out;
        return !_stop;
    }
};

class ZipProgress : public codec::IProgress {
    IArchiveUpdateCallback& _callback;
    std::vector<ZipWork>& _batch;
    UInt32 _first, _written = 0;
    UInt64 _inputBase, _outputBase;

    auto report(UInt32 current) -> bool {
        UInt64 itemBytes = 0, input = _inputBase, output = _outputBase;
        for (UInt32 i = 0; i < _batch.size(); ++i) {
            const UInt64 processed = _batch[i].processed;
            if (i == current)
                itemBytes = processed;
            input += processed;
            output += _batch[i].encoded;
        }
        return _callback.onItemProgress(_first + current, itemBytes, _first + _written, input, output);
    }

  public:
    ZipProgress(IArchiveUpdateCallback& callback, std::vector<ZipWork>& batch, UInt32 first, UInt64 input,
                UInt64 output)
        : _callback(callback), _batch(batch), _first(first), _inputBase(input), _outputBase(output) {}

    auto report() -> bool { return report(_written); }

    auto onProgress(const UInt64* input, const UInt64* output) -> bool override {
        if (input)
            _batch[_written].processed = *input;
        if (output)
            _batch[_written].encoded = *output;
        return report();
    }

    auto finishItem() -> VoidResult {
        const auto current = _written++;
        if (!report(current))
            return ErrorCode::ProgressAbort;
        return _callback.setOperationResult(0);
    }
};

// --- ZipWriter ---
class ZipWriter : public ArchiveWriter {
    std::string _password;
    enum class Method { Auto, Store, Deflate };
    Method _method = Method::Auto;
    UInt32 _level = 5, _threads = std::min(8u, std::max(1u, std::thread::hardware_concurrency()));
    bool _aes = true, _explicitEncryption = false;
    bool _gbk = false;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        if (numProps && (!names || !values))
            return ErrorCode::InvalidArg;
        auto password = _password;
        auto method = _method;
        auto level = _level;
        auto threads = _threads;
        bool aes = _aes, explicitEncryption = _explicitEncryption;
        bool gbk = _gbk;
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
            if (names[i] == "threads") {
                auto value = std::get_if<UInt32>(&values[i]);
                if (!value || *value == 0)
                    return ErrorCode::InvalidArg;
                threads = *value;
                continue;
            }
            if (names[i] == "filenameEncoding") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value || (*value != "UTF-8" && *value != "GBK"))
                    return ErrorCode::InvalidArg;
                gbk = *value == "GBK";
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
        _threads = threads;
        _gbk = gbk;
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 n, IArchiveUpdateCallback* cb)
        -> VoidResult override {
        if (!out || (n && !cb) || (_explicitEncryption && _password.empty()))
            return ErrorCode::InvalidArg;
        CrcGenerateTable();
        prepareArchiveCrypto();
        auto* seekable = out->randomAccess();
        UInt64 base = 0;
        if (seekable) {
            auto start = seekable->seek(0, io::SeekOrigin::Cur);
            if (!start)
                return start.error();
            base = *start;
        }
        CountedOutput output(*out);
        std::vector<ZE> es;
        es.reserve(n);
        UInt64 processed = 0, encoded = 0;
        const bool canCompress = _level && _method != Method::Store;
        const UInt32 workers =
            canCompress ? std::min({_threads, std::max(1u, std::thread::hardware_concurrency()), 8u}) : 1;
        std::unique_ptr<BoundedWorkers> pool;
        for (UInt32 offset = 0; offset < n;) {
            UInt32 count = 0;
            UInt64 batchBytes = 0;
            const UInt32 maxBatchItems = workers > 1 ? std::min(n - offset, workers * 8u) : 1u;
            while (count < maxBatchItems) {
                UInt64 size = 0;
                auto known = cb->getArchiveSize(offset + count, &size);
                if (!known) {
                    if (known.error() != ErrorCode::NotImplemented) return known.error();
                    // Unknown-length streams retain disk-backed bounded staging.
                    size = 4 * 1024 * 1024;
                }
                if (size > 4 * 1024 * 1024 || batchBytes + size > 48 * 1024 * 1024) break;
                batchBytes += size; ++count;
            }
            if (!count) count = 1;
            std::vector<ZipWork> batch(count);
            for (UInt32 i = 0; i < count; ++i)
                Z7_TRY(openItem(*cb, offset + i, batch[i]));
            if (count == 1) { batch.front().threads = workers; }
            else if (!pool) pool = std::make_unique<BoundedWorkers>(workers);
            ZipProgress progress(*cb, batch, offset, processed, encoded);
            if (count == 1) {
                auto& work = batch.front();
                const bool automatic =
                    work.input && canCompress && _method == Method::Auto && (!work.expected || *work.expected > 32);
                if (seekable && (!automatic || !work.expected || *work.expected > 4 * 1024 * 1024) && (!work.entry.encrypted || _aes)) {
                    Z7_TRY(writeDirect(*seekable, base, output, work, progress));
                } else {
                    Z7_TRY(stage(work, progress));
                    Z7_TRY(writeStaged(output, work, &progress));
                }
                Z7_TRY(progress.finishItem());
            } else {
                Z7_TRY(writeBatch(batch, output, progress, *pool));
            }
            for (auto& work : batch) {
                processed += work.entry.usize;
                encoded += work.encoded;
                es.push_back(std::move(work.entry));
            }
            offset += count;
        }

        // --- Central directory ---
        std::vector<Byte> o;
        UInt64 cdOff = output.size();
        for (auto& e : es) {
            bool wzAes = (e.method == 99);
            bool eZip64 = (e.csize >= UINT32_MAX) || (e.usize >= UINT32_MAX) || (e.off >= UINT32_MAX);

            std::vector<Byte> xtra = buildExtra(e.method, e.actualMethod, e.csize, e.usize, e.off, true);
            appendUnicodeName(xtra, e);
            if (xtra.size() > UINT16_MAX)
                return ErrorCode::InvalidArg;

            UInt32 hdrCrc = wzAes ? 0 : e.crc;
            UInt32 hdrCsize = e.csize >= UINT32_MAX ? UINT32_MAX : (UInt32)e.csize;
            UInt32 hdrUsize = e.usize >= UINT32_MAX ? UINT32_MAX : (UInt32)e.usize;
            UInt32 hdrOff = e.off >= UINT32_MAX ? UINT32_MAX : (UInt32)e.off;

            w32(o, kCentralSig);
            w16(o, eZip64 ? 45 : 20); // version made by
            w16(o, eZip64 ? 45 : 20); // version needed to extract
            w16(o, entryFlags(e));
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
            Z7_TRY(output.writeExact(o.data(), o.size()));
            o.clear();
        }

        UInt64 cdEnd = output.size();
        UInt64 cdSize = cdEnd - cdOff;

        // Determine if Zip64 EOCD is needed
        bool needZip64 = (es.size() >= UINT16_MAX) || (cdSize >= UINT32_MAX) || (cdOff >= UINT32_MAX);
        if (!needZip64) {
            for (auto& e : es) {
                if (e.csize >= UINT32_MAX || e.usize >= UINT32_MAX || e.off >= UINT32_MAX) {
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

        return output.writeExact(o.data(), o.size());
    }

  private:
    auto openItem(IArchiveUpdateCallback& cb, UInt32 index, ZipWork& work) -> VoidResult {
        Int32 newData = 1, newProps = 1;
        UInt32 oldIndex = 0;
        Z7_TRY(cb.getUpdateItemInfo(index, &newData, &newProps, &oldIndex));
        Z7_TRY(cb.getStream(index, &work.input));
        auto& entry = work.entry;
        if (!cb.getArchiveName(index, &entry.name))
            entry.name = "file" + std::to_string(index);
        FileTime modified;
        if (cb.getArchiveMTime(index, &modified)) {
            const auto dos = time::toDos(modified);
            entry.dosDate = dos.first;
            entry.dosTime = dos.second;
        }
        if (!work.input && !entry.name.empty() && entry.name.back() != '/')
            entry.name += '/';
        if (_gbk) {
            auto encoded = text::convertToGbk(entry.name);
            if (!encoded)
                return encoded.error();
            entry.unicodeName = std::move(entry.name);
            entry.name = std::move(*encoded);
        }
        if (entry.name.size() > UINT16_MAX)
            return ErrorCode::InvalidArg;
        entry.encrypted = work.input && !_password.empty();
        UInt64 size = 0;
        auto result = cb.getArchiveSize(index, &size);
        if (result)
            work.expected = size;
        else if (result.error() != ErrorCode::NotImplemented)
            return result.error();
        return {};
    }

    auto encode(ZipWork& work, io::SequentialWriter& out, codec::IProgress& progress, bool deflate,
                io::SequentialWriter* raw = nullptr) -> VoidResult {
        if (!work.input)
            return {};
        auto& entry = work.entry;
        CheckedInput input(*work.input);
        CountedOutput compressed(out);
        if (deflate) {
            auto encoder = core::CodecRegistry::instance().createEncoder(0x40108);
            if (!encoder)
                return ErrorCode::Unsupported;
            const codec::CoderProperty level{codec::CoderPropID::Level, _level};
            Z7_TRY(encoder->setProperties(&level, 1));
            Z7_TRY(encoder->setNumThreads(work.threads));
            if (raw) {
                TeeInput tee(input, *raw);
                Z7_TRY(encoder->code(tee, compressed, work.expected, {}, &progress));
            } else {
                Z7_TRY(encoder->code(input, compressed, work.expected, {}, &progress));
            }
        } else {
            Z7_TRY(copyStream(input, compressed, &progress));
        }
        entry.usize = input.size();
        if (work.expected && entry.usize != *work.expected)
            return ErrorCode::DataError;
        entry.crc = input.crc();
        work.processed = entry.usize;
        work.encoded = compressed.size();
        work.payloadSize = compressed.size();
        entry.actualMethod = deflate ? 8 : 0;
        return {};
    }

    auto stage(ZipWork& work, codec::IProgress& progress) -> VoidResult {
        if (!work.input)
            return {};
        const bool automatic = _method == Method::Auto && (!work.expected || *work.expected > 32);
        const bool deflate = _level && (_method == Method::Deflate || automatic);
        if (work.expected && *work.expected <= 4 * 1024 * 1024) {
            {
                ZipMemoryOutput packed(SizeT(*work.expected) + 64 * 1024), raw(SizeT(*work.expected) + 64 * 1024);
                Z7_TRY(encode(work, packed, progress, deflate, deflate && automatic ? &raw : nullptr));
                if (deflate && automatic && packed.size() >= work.entry.usize) {
                    work.bytes = raw.takeBuffer(); work.entry.actualMethod = 0;
                } else work.bytes = packed.takeBuffer();
            }
            if (work.entry.encrypted) {
                io::MemoryWriter ciphertext(work.bytes.size() + 32);
                ZipEncryptionOutput encrypted(ciphertext, _aes);
                Z7_TRY(encrypted.start(_password, work.entry.crc));
                Z7_TRY(encrypted.writeExact(work.bytes.data(), work.bytes.size()));
                Z7_TRY(encrypted.finish());
                work.bytes = ciphertext.takeBuffer();
            }
            work.payloadSize = work.bytes.size(); work.memory = true;
            return {};
        }
        Z7_TRY(work.compressed.open());
        if (deflate && automatic)
            Z7_TRY(work.raw.open());
        Z7_TRY(encode(work, work.compressed.output(), progress, deflate,
                      deflate && automatic ? &work.raw.output() : nullptr));
        work.payload = &work.compressed;
        if (deflate && automatic && work.payloadSize >= work.entry.usize) {
            work.payload = &work.raw;
            work.payloadSize = work.entry.usize;
            work.entry.actualMethod = 0;
        }
        return {};
    }

    auto writeBatch(std::vector<ZipWork>& batch, CountedOutput& output, ZipProgress& progress,
                    BoundedWorkers& pool) -> VoidResult {
        std::atomic<bool> stop{false};
        std::vector<VoidResult> results(batch.size());
        std::vector<std::future<void>> tasks;
        // Join on every return path before worker progress state leaves scope.
        struct Join { std::vector<std::future<void>>& tasks; std::atomic<bool>& stop;
            ~Join() { stop = true; for (auto& t : tasks) if (t.valid()) t.wait(); }
        } join{tasks, stop};
        for (SizeT i = 0; i < batch.size(); ++i)
            tasks.push_back(pool.submit([&, i] {
                ZipWorkerProgress worker(batch[i], stop);
                results[i] = stage(batch[i], worker);
            }));
        for (SizeT i = 0; i < tasks.size(); ++i) {
            while (tasks[i].wait_for(std::chrono::milliseconds(10)) != std::future_status::ready)
                if (!progress.report()) return ErrorCode::ProgressAbort;
            tasks[i].get();
            Z7_TRY(results[i]);
            if (!progress.report()) return ErrorCode::ProgressAbort;
            Z7_TRY(writeStaged(output, batch[i], &progress));
            Z7_TRY(progress.finishItem());
        }
        return {};
    }

    auto writeStaged(CountedOutput& out, ZipWork& work, codec::IProgress* progress) -> VoidResult {
        auto& entry = work.entry;
        entry.off = out.size();
        entry.method = entry.encrypted && _aes ? 99 : entry.actualMethod;
        entry.csize = work.payloadSize;
        if (entry.encrypted && !work.memory)
            entry.csize += _aes ? kWzAesSaltSize + kWzAesPwdVerifSize + kWzAesMacSize : 12;
        Z7_TRY(writeLocal(out, entry, entry.csize >= UINT32_MAX || entry.usize >= UINT32_MAX));
        if (work.memory) return out.writeExact(work.bytes.data(), work.bytes.size());
        if (!work.payload) return {};
        Z7_TRY(work.payload->rewind());
        if (!entry.encrypted)
            return copyStream(work.payload->input(), out, progress, false);
        ZipEncryptionOutput encrypted(out, _aes);
        Z7_TRY(encrypted.start(_password, entry.crc));
        Z7_TRY(copyStream(work.payload->input(), encrypted, progress, false));
        return encrypted.finish();
    }

    auto writeDirect(io::RandomAccessWriter& seekable, UInt64 base, CountedOutput& out, ZipWork& work,
                     codec::IProgress& progress) -> VoidResult {
        auto& entry = work.entry;
        const bool deflate = work.input && _level && _method != Method::Store;
        entry.actualMethod = deflate ? 8 : 0;
        entry.method = entry.encrypted ? 99 : entry.actualMethod;
        entry.off = out.size();
        const bool zip64 = !work.expected || *work.expected >= 0xFFF00000;
        Z7_TRY(writeLocal(out, entry, zip64));
        const auto payloadStart = out.size();
        if (entry.encrypted) {
            ZipEncryptionOutput encrypted(out, true);
            Z7_TRY(encrypted.start(_password, 0));
            Z7_TRY(encode(work, encrypted, progress, deflate));
            Z7_TRY(encrypted.finish());
        } else {
            Z7_TRY(encode(work, out, progress, deflate));
        }
        entry.csize = out.size() - payloadStart;
        auto position = seekable.seek(static_cast<Int64>(base + entry.off), io::SeekOrigin::Set);
        if (!position)
            return position.error();
        Z7_TRY(writeLocal(seekable, entry, zip64));
        position = seekable.seek(static_cast<Int64>(base + out.size()), io::SeekOrigin::Set);
        if (!position)
            return position.error();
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
