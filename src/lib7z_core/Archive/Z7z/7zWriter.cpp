// 7zWriter.cpp - 7z archive writer with encryption support
// Creates 7z archives with optional AES-256-CBC encryption

#include "lib7z/codec/Coder.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../WriterStream.h"
#include "../CryptoInit.h"
#include "7zCrc.h"
#include "Aes.h"
#include "Alloc.h"
#include "CpuArch.h"
#include "Sha256.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <memory>
#include <thread>
#include <vector>
#ifdef _WIN32
    #include <wincrypt.h>
    #include <windows.h>
    #pragma comment(lib, "advapi32.lib")
#endif

namespace lib7z::archive {
namespace {

static constexpr Byte kSignature[6] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
static constexpr unsigned kAesKeySize = 32;
static constexpr unsigned kAesSaltSize = 16;
static constexpr unsigned kAesIvSize = 16;

inline void writeUInt64LE(Byte* p, UInt64 v) {
    p[0] = (Byte)v;
    p[1] = (Byte)(v >> 8);
    p[2] = (Byte)(v >> 16);
    p[3] = (Byte)(v >> 24);
    p[4] = (Byte)(v >> 32);
    p[5] = (Byte)(v >> 40);
    p[6] = (Byte)(v >> 48);
    p[7] = (Byte)(v >> 56);
}

class Z7zWriterImpl : public ArchiveWriter {
    std::string _password;
    Byte _salt[kAesSaltSize];
    Byte _iv[kAesIvSize];
    int _level = 5;
    bool _headerEncryption = false; // -mhe=on
    bool _solid = true;
    UInt32 _method = 0x21, _threads = 0, _dictionarySize = 0;
    UInt64 _solidBlockSize = 0;
    static constexpr unsigned kNumCyclesPower = 19;

    struct FileEntry {
        std::string name;
        UInt64 size = 0;
        UInt32 crc = 0;
        bool isDir = false;
        std::optional<UInt64> expected;
        std::optional<UInt64> mtime;
    };
    struct Pack {
        std::vector<Byte> properties;
        std::vector<SizeT> files;
        UInt64 unpacked = 0, packed = 0, aesSize = 0;
        UInt32 method = 0;
        bool encrypted = false;
        std::array<Byte, kAesSaltSize> salt{};
        std::array<Byte, kAesIvSize> iv{};
    };

    class SolidInput : public io::SequentialReader {
        IArchiveUpdateCallback& _callback;
        std::vector<FileEntry>& _files;
        Pack& _pack;
        SizeT _index, _end;
        std::unique_ptr<io::SequentialReader> _in;
        UInt32 _crc = CRC_INIT_VAL;

      public:
        SolidInput(IArchiveUpdateCallback& callback, std::vector<FileEntry>& files, Pack& pack, SizeT start, SizeT end)
            : _callback(callback), _files(files), _pack(pack), _index(start), _end(end) {}

        auto read(Byte* data, SizeT size) -> Result<SizeT> override {
            if (!size)
                return SizeT{0};
            while (_index < _end) {
                auto& file = _files[_index];
                if (!_in) {
                    Z7_TRY(_callback.getStream(static_cast<UInt32>(_index), &_in));
                    if (!_in) {
                        file.isDir = true;
                        ++_index;
                        continue;
                    }
                    _crc = CRC_INIT_VAL;
                }
                auto result = _in->read(data, size);
                if (!result)
                    return result.error();
                if (*result) {
                    _crc = CrcUpdate(_crc, data, *result);
                    file.size += *result;
                    _pack.unpacked += *result;
                    return *result;
                }
                if (file.expected && *file.expected != file.size)
                    return ErrorCode::DataError;
                if (file.size) {
                    file.crc = CRC_GET_DIGEST(_crc);
                    _pack.files.push_back(_index);
                }
                _in.reset();
                ++_index;
            }
            return SizeT{0};
        }
    };

    class PrefixedInput : public io::SequentialReader {
        io::SequentialReader& _in;
        std::array<Byte, 64 * 1024> _first;
        SizeT _offset = 0, _size = 0;

      public:
        explicit PrefixedInput(io::SequentialReader& in) : _in(in) {}
        auto prime() -> Result<SizeT> {
            auto result = _in.read(_first.data(), _first.size());
            if (result)
                _size = *result;
            return result;
        }
        auto read(Byte* data, SizeT size) -> Result<SizeT> override {
            if (_offset == _size)
                return _in.read(data, size);
            const auto count = std::min(size, _size - _offset);
            std::memcpy(data, _first.data() + _offset, count);
            _offset += count;
            return count;
        }
    };

    class AesOutput : public io::SequentialWriter {
        io::SequentialWriter& _out;
        alignas(16) UInt32 _aes[AES_NUM_IVMRK_WORDS + 4];
        alignas(16) Byte _buffer[64 * 1024];
        SizeT _used = 0;
        UInt64 _size = 0;

        auto emit() -> VoidResult {
            const auto full = _used & ~(SizeT(AES_BLOCK_SIZE) - 1);
            if (full == 0)
                return {};
            g_AesCbc_Encode(_aes, _buffer, full / AES_BLOCK_SIZE);
            Z7_TRY(_out.writeExact(_buffer, full));
            _used -= full;
            std::memmove(_buffer, _buffer + full, _used);
            return {};
        }

      public:
        AesOutput(io::SequentialWriter& out, const std::string& password, const Byte* salt, const Byte* iv)
            : _out(out) {
            Byte key[kAesKeySize];
            const auto bytes = text::passwordBytes(password);
            deriveKey(bytes.data(), bytes.size(), salt, kAesSaltSize, key);
            Aes_SetKey_Enc(_aes + 4, key, kAesKeySize);
            AesCbc_Init(_aes, iv);
        }

        auto size() const -> UInt64 { return _size; }

        auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
            for (SizeT offset = 0; offset < size;) {
                const auto count = std::min(sizeof(_buffer) - _used, size - offset);
                std::memcpy(_buffer + _used, data + offset, count);
                _used += count;
                offset += count;
                if (_used == sizeof(_buffer))
                    Z7_TRY(emit());
            }
            Z7_TRY(emit());
            _size += size;
            return size;
        }

        auto finish() -> VoidResult {
            if (!_used)
                return {};
            const auto padded = (_used + AES_BLOCK_SIZE - 1) & ~(SizeT(AES_BLOCK_SIZE) - 1);
            std::memset(_buffer + _used, 0, padded - _used);
            _used = padded;
            return emit();
        }
    };

    static void randomBytes(Byte* buf, SizeT size) {
#ifdef _WIN32
        // Use CryptGenRandom via advapi32 for cryptographic-quality random bytes
        HCRYPTPROV hProv = 0;
        if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
            CryptGenRandom(hProv, (DWORD)size, buf);
            CryptReleaseContext(hProv, 0);
            return;
        }
        // Fallback: LCG
        static unsigned seed = (unsigned)std::time(nullptr);
        for (SizeT i = 0; i < size; i++) {
            seed = seed * 1103515245 + 12345;
            buf[i] = (Byte)(seed >> 16);
        }
#else
        FILE* f = std::fopen("/dev/urandom", "rb");
        if (f) {
            const auto received = std::fread(buf, 1, size, f);
            std::fclose(f);
            buf += received;
            size -= received;
        }
        for (SizeT i = 0; i < size; i++)
            buf[i] = (Byte)(std::rand() & 0xFF);
#endif
    }

    static void deriveKey(const Byte* password, SizeT passwordSize, const Byte* salt, SizeT saltSize, Byte* key) {
        prepareArchiveCrypto();
        const unsigned numCyclesPower = 19;
        const unsigned kUnrPow = 6;
        UInt32 numUnroll = (1u << kUnrPow);
        const SizeT bufBase = 8 + saltSize + passwordSize;
        std::vector<Byte> work(sizeof(CSha256) + (size_t)bufBase * numUnroll + bufBase);
        Byte* buf = work.data() + sizeof(CSha256);
        CSha256* sha = (CSha256*)(void*)work.data();

        std::memcpy(buf, salt, saltSize);
        std::memcpy(buf + saltSize, password, passwordSize);
        std::memset(buf + bufBase - 8, 0, 8);

        Byte* d = buf;
        for (UInt32 i = 1; i < numUnroll; i++) {
            d += bufBase;
            std::memcpy(d, buf, bufBase);
        }

        Sha256_Init(sha);
        UInt32 numRounds = (UInt32)1 << numCyclesPower;
        UInt32 r = 0;
        do {
            Byte* dst = buf + bufBase - 8;
            UInt32 i = r;
            r += numUnroll;
            do {
                dst[0] = (Byte)(i & 0xFF);
                dst[1] = (Byte)((i >> 8) & 0xFF);
                dst[2] = (Byte)((i >> 16) & 0xFF);
                dst[3] = (Byte)((i >> 24) & 0xFF);
                i++;
                dst += bufBase;
            } while (i < r);
            Sha256_Update(sha, buf, (size_t)bufBase * numUnroll);
        } while (r < numRounds);
        Sha256_Final(sha, key);
    }

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        if (numProps && (!names || !values))
            return ErrorCode::InvalidArg;
        auto password = _password;
        int level = _level;
        bool headerEncryption = _headerEncryption, solid = _solid;
        auto solidBlockSize = _solidBlockSize;
        auto threads = _threads;
        auto dictionarySize = _dictionarySize;
        UInt32 method = _method;
        for (UInt32 i = 0; i < numProps; ++i) {
            const auto& name = names[i];
            if (name == "password") {
                if (auto s = std::get_if<std::string>(&values[i])) {
                    password = *s;
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
            if (name == "mx") {
                if (auto v = std::get_if<UInt32>(&values[i])) {
                    if (*v > 9)
                        return ErrorCode::InvalidArg;
                    level = (int)*v;
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
            if (name == "he" || name == "solid" || name == "s") {
                bool value;
                if (auto v = std::get_if<bool>(&values[i]))
                    value = *v;
                else if (auto text = std::get_if<std::string>(&values[i])) {
                    if (*text != "on" && *text != "off")
                        return ErrorCode::InvalidArg;
                    value = *text == "on";
                } else
                    return ErrorCode::InvalidArg;
                if (name == "he")
                    headerEncryption = value;
                else
                    solid = value;
                continue;
            }
            if (name == "method" || name == "m" || name == "0") {
                auto v = std::get_if<std::string>(&values[i]);
                if (!v)
                    return ErrorCode::InvalidArg;
                std::string value = *v;
                std::transform(value.begin(), value.end(), value.begin(),
                               [](unsigned char c) { return (char)std::tolower(c); });
                if (value == "copy" || value == "store" || value == "0")
                    method = 0;
                else if (value == "lzma2")
                    method = 0x21;
                else if (value == "lzma")
                    method = 0x30101;
                else if (value == "ppmd")
                    method = 0x30401;
                else if (value == "bzip2")
                    method = 0x40202;
                else
                    return ErrorCode::Unsupported;
                continue;
            }
            if (name == "solidBlockSize") {
                if (auto value = std::get_if<UInt64>(&values[i])) {
                    solidBlockSize = *value;
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
            if (name == "threads" || name == "dictionarySize") {
                if (auto value = std::get_if<UInt32>(&values[i])) {
                    (name == "threads" ? threads : dictionarySize) = *value;
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
            return ErrorCode::Unsupported;
        }
        _password = std::move(password);
        _level = level;
        _headerEncryption = headerEncryption;
        _solid = solid;
        _method = method;
        _solidBlockSize = solidBlockSize;
        _threads = threads;
        _dictionarySize = dictionarySize;
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!outStream || (!callback && numItems))
            return ErrorCode::InvalidArg;

        if (_headerEncryption && _password.empty())
            return ErrorCode::InvalidArg;
        CrcGenerateTable();
        std::vector<FileEntry> files(numItems);
        for (UInt32 i = 0; i < numItems; ++i) {
            Int32 newData = 1, newProps = 1;
            UInt32 oldIndex = 0;
            Z7_TRY(callback->getUpdateItemInfo(i, &newData, &newProps, &oldIndex));
            auto& file = files[i];
            if (!callback->getArchiveName(i, &file.name))
                file.name = "file" + std::to_string(i);
            FileTime modified{};
            if (callback->getArchiveMTime(i, &modified))
                file.mtime = time::toNtfs(modified);
            UInt64 size = 0;
            auto known = callback->getArchiveSize(i, &size);
            if (known)
                file.expected = size;
            else if (known.error() != ErrorCode::NotImplemented)
                return known.error();
        }

        Z7_TRY(writeArchive(*outStream, files, callback));
        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }

  private:
    auto writeArchive(io::SequentialWriter& out, std::vector<FileEntry>& files, IArchiveUpdateCallback* callback)
        -> VoidResult {
        auto* seekable = out.randomAccess();
        TemporaryStream spool;
        UInt64 start = 0;
        Byte prefix[32] = {};
        if (seekable) {
            auto position = seekable->seek(0, io::SeekOrigin::Cur);
            if (!position)
                return position.error();
            start = *position;
            Z7_TRY(out.writeExact(prefix, sizeof(prefix)));
        } else {
            Z7_TRY(spool.open());
        }
        auto& payload = seekable ? out : spool.output();

        std::vector<Pack> packs;
        UInt64 packedSize = 0, unpackedSize = 0, encodedSize = 0;
        for (SizeT begin = 0; begin < files.size();) {
            SizeT end = begin + 1;
            auto expected = files[begin].expected;
            while (_solid && end < files.size()) {
                const auto size = files[end].expected;
                if (_solidBlockSize &&
                    (!expected || !size ||
                     (*size && (*expected > _solidBlockSize || *size > _solidBlockSize - *expected))))
                    break;
                if (expected && size)
                    *expected += *size;
                else
                    expected.reset();
                ++end;
            }

            Pack pack;
            SolidInput input(*callback, files, pack, begin, end);
            PrefixedInput source(input);
            begin = end;
            auto first = source.prime();
            if (!first)
                return first.error();
            if (!*first)
                continue;

            pack.method = _level == 0 ? 0 : _method;
            pack.encrypted = !_password.empty();

            CountedOutput packed(payload);
            std::unique_ptr<AesOutput> aes;
            if (pack.encrypted) {
                randomBytes(pack.salt.data(), pack.salt.size());
                randomBytes(pack.iv.data(), pack.iv.size());
                aes = std::make_unique<AesOutput>(packed, _password, pack.salt.data(), pack.iv.data());
            }
            auto& target = aes ? static_cast<io::SequentialWriter&>(*aes) : packed;
            OffsetProgress progress(callback, unpackedSize, encodedSize);
            if (pack.method) {
                auto encoder = core::CodecRegistry::instance().createEncoder(pack.method);
                if (!encoder)
                    return ErrorCode::Unsupported;
                std::vector<codec::CoderProperty> properties{{codec::CoderPropID::Level, UInt32(_level)}};
                const bool lzma = pack.method == 0x21 || pack.method == 0x30101;
                if (pack.method == 0x21)
                    properties.push_back({codec::CoderPropID::NumThreads,
                                          _threads ? _threads : std::max(1u, std::thread::hardware_concurrency())});
                else if (pack.method == 0x30101 && _threads)
                    properties.push_back({codec::CoderPropID::NumThreads, std::min(_threads, UInt32{2})});
                else if (_threads)
                    properties.push_back({codec::CoderPropID::NumThreads, _threads});
                if (_dictionarySize && (lzma || pack.method == 0x30401))
                    properties.push_back({lzma ? codec::CoderPropID::DictionarySize : codec::CoderPropID::UsedMemorySize,
                                          _dictionarySize});
                Z7_TRY(encoder->setProperties(properties.data(), properties.size()));
                Z7_TRY(encoder->code(source, target, expected, {}, &progress));
                // Ensure SolidInput finalizes the last file's CRC and entry record
                // even when an encoder stops immediately at the hinted input size.
                Byte eofProbe = 0;
                auto tail = source.read(&eofProbe, 1);
                if (!tail)
                    return tail.error();
                if (*tail != 0)
                    return ErrorCode::DataError;
                io::MemoryWriter encodedProperties;
                Z7_TRY(encoder->writeCoderProperties(encodedProperties));
                pack.properties = encodedProperties.takeBuffer();
            } else {
                Z7_TRY(copyStream(source, target, &progress));
            }
            pack.aesSize = aes ? aes->size() : packed.size();
            if (aes)
                Z7_TRY(aes->finish());
            pack.packed = packed.size();
            packedSize += pack.packed;
            unpackedSize += pack.unpacked;
            encodedSize += pack.aesSize;
            if (!callback->onProgress(&unpackedSize, &encodedSize))
                return ErrorCode::ProgressAbort;
            packs.push_back(std::move(pack));
        }
        auto header = buildHeader(files, packs);

        std::vector<Byte> headerPack;
        std::vector<Byte> nextHeader = header;
        if (_headerEncryption) {
            // Inner metadata already captured the file stream's salt and IV.
            // Encrypting metadata generates an independent salt and IV.
            Z7_TRY(encryptAes(header, headerPack));
            nextHeader.clear();
            nextHeader.push_back(0x17); // EncodedHeader
            nextHeader.push_back(0x06); // PackInfo
            writeVarInt(nextHeader, packedSize);
            writeVarInt(nextHeader, 1);
            nextHeader.push_back(0x09);
            writeVarInt(nextHeader, headerPack.size());
            nextHeader.push_back(0);
            nextHeader.push_back(0x07); // UnpackInfo
            nextHeader.push_back(0x0B);
            writeVarInt(nextHeader, 1);
            nextHeader.push_back(0);
            writeVarInt(nextHeader, 1);
            appendAesCoder(nextHeader, _salt, _iv);
            nextHeader.push_back(0x0C);
            writeVarInt(nextHeader, header.size());
            nextHeader.push_back(0x0A);
            nextHeader.push_back(1);
            UInt32 crc = CrcCalc(header.data(), header.size());
            for (unsigned shift = 0; shift < 32; shift += 8)
                nextHeader.push_back((Byte)(crc >> shift));
            nextHeader.push_back(0);
            nextHeader.push_back(0);
        }
        std::copy(std::begin(kSignature), std::end(kSignature), prefix);
        prefix[7] = 4;
        Byte* startHeader = prefix + 8;
        writeUInt64LE(startHeader + 4, packedSize + headerPack.size());
        writeUInt64LE(startHeader + 12, nextHeader.size());
        SetUi32(startHeader + 20, CrcCalc(nextHeader.data(), nextHeader.size()));
        SetUi32(startHeader, CrcCalc(startHeader + 4, 20));
        if (seekable) {
            auto position = seekable->seek(static_cast<Int64>(start), io::SeekOrigin::Set);
            if (!position)
                return position.error();
            Z7_TRY(out.writeExact(prefix, sizeof(prefix)));
            position = seekable->seek(static_cast<Int64>(start + sizeof(prefix) + packedSize), io::SeekOrigin::Set);
            if (!position)
                return position.error();
        } else {
            Z7_TRY(out.writeExact(prefix, sizeof(prefix)));
            Z7_TRY(spool.rewind());
            OffsetProgress progress(callback, unpackedSize, encodedSize);
            Z7_TRY(copyStream(spool.input(), out, &progress, false));
        }
        Z7_TRY(out.writeExact(headerPack.data(), headerPack.size()));
        return out.writeExact(nextHeader.data(), nextHeader.size());
    }

    void appendAesCoder(std::vector<Byte>& header, const Byte* salt, const Byte* iv) {
        header.insert(header.end(), {0x24, 0x06, 0xF1, 0x07, 0x01});
        writeVarInt(header, 34);
        header.push_back((Byte)(0xC0 | kNumCyclesPower));
        header.push_back(0xFF);
        header.insert(header.end(), salt, salt + kAesSaltSize);
        header.insert(header.end(), iv, iv + kAesIvSize);
    }

    auto encryptAes(const std::vector<Byte>& data, std::vector<Byte>& result) -> VoidResult {
        randomBytes(_salt, kAesSaltSize);
        randomBytes(_iv, kAesIvSize);

        io::MemoryWriter output;
        AesOutput aes(output, _password, _salt, _iv);
        Z7_TRY(aes.writeExact(data.data(), data.size()));
        Z7_TRY(aes.finish());
        result = output.takeBuffer();
        return {};
    }

    std::vector<Byte> buildHeader(const std::vector<FileEntry>& files, const std::vector<Pack>& packs) {
        std::vector<Byte> h{0x01}; // Header
        SizeT emptyCount = 0;
        for (const auto& file : files)
            if (!file.size)
                ++emptyCount;
        if (!packs.empty()) {
            h.push_back(0x04); // MainStreamsInfo
            h.push_back(0x06);
            writeVarInt(h, 0);
            writeVarInt(h, packs.size());
            h.push_back(0x09);
            for (const auto& pack : packs)
                writeVarInt(h, pack.packed);
            h.push_back(0);
            h.push_back(0x07);
            h.push_back(0x0B);
            writeVarInt(h, packs.size());
            h.push_back(0);
            for (const auto& pack : packs) {
                writeVarInt(h, pack.encrypted ? 2 : 1);
                if (pack.encrypted)
                    appendAesCoder(h, pack.salt.data(), pack.iv.data());
                if (!pack.method)
                    h.insert(h.end(), {1, 0});
                else {
                    const Byte idSize = pack.method <= 0xFF ? 1 : 3;
                    h.push_back(idSize | (pack.properties.empty() ? 0 : 0x20));
                    for (int shift = (idSize - 1) * 8; shift >= 0; shift -= 8)
                        h.push_back(static_cast<Byte>(pack.method >> shift));
                    if (!pack.properties.empty()) {
                        writeVarInt(h, pack.properties.size());
                        h.insert(h.end(), pack.properties.begin(), pack.properties.end());
                    }
                }
                if (pack.encrypted) {
                    writeVarInt(h, 1);
                    writeVarInt(h, 0);
                }
            }
            h.push_back(0x0C);
            for (const auto& pack : packs) {
                if (pack.encrypted)
                    writeVarInt(h, pack.aesSize);
                writeVarInt(h, pack.unpacked);
            }
            h.push_back(0); // UnpackInfo end
            h.push_back(0x08);
            h.push_back(0x0D); // SubStreamsInfo / NumUnpackStream
            for (const auto& pack : packs)
                writeVarInt(h, pack.files.size());
            bool multiple =
                std::any_of(packs.begin(), packs.end(), [](const Pack& pack) { return pack.files.size() > 1; });
            if (multiple) {
                h.push_back(0x09);
                for (const auto& pack : packs)
                    for (SizeT i = 0; i + 1 < pack.files.size(); ++i)
                        writeVarInt(h, files[pack.files[i]].size);
            }
            h.push_back(0x0A);
            h.push_back(1); // per-file CRCs (no folder-level digest)
            for (const auto& pack : packs)
                for (SizeT index : pack.files) {
                    UInt32 crc = files[index].crc;
                    for (unsigned shift = 0; shift < 32; shift += 8)
                        h.push_back((Byte)(crc >> shift));
                }
            h.push_back(0);
            h.push_back(0);
        }
        h.push_back(0x05);
        writeVarInt(h, files.size()); // FilesInfo
        std::vector<Byte> names;
        for (const auto& file : files) {
            auto encoded = text::passwordBytes(file.name);
            names.insert(names.end(), encoded.begin(), encoded.end());
            names.push_back(0);
            names.push_back(0);
        }
        h.push_back(0x11);
        writeVarInt(h, names.size() + 1);
        h.push_back(0);
        h.insert(h.end(), names.begin(), names.end());
        if (emptyCount) {
            std::vector<Byte> emptyBits((files.size() + 7) / 8, 0);
            std::vector<Byte> fileBits((emptyCount + 7) / 8, 0);
            size_t index = 0;
            for (size_t i = 0; i < files.size(); ++i)
                if (!files[i].size) {
                    emptyBits[i / 8] |= (Byte)(0x80 >> (i % 8));
                    if (!files[i].isDir)
                        fileBits[index / 8] |= (Byte)(0x80 >> (index % 8));
                    ++index;
                }
            h.push_back(0x0E);
            writeVarInt(h, emptyBits.size());
            h.insert(h.end(), emptyBits.begin(), emptyBits.end());
            h.push_back(0x0F);
            writeVarInt(h, fileBits.size());
            h.insert(h.end(), fileBits.begin(), fileBits.end());
        }
        size_t definedTimes = 0;
        for (const auto& file : files)
            if (file.mtime)
                ++definedTimes;
        if (definedTimes) {
            bool all = definedTimes == files.size();
            std::vector<Byte> bits((files.size() + 7) / 8, 0);
            for (size_t i = 0; i < files.size(); ++i)
                if (files[i].mtime)
                    bits[i / 8] |= (Byte)(0x80 >> (i % 8));
            h.push_back(0x14); // MTime
            writeVarInt(h, 2 + (all ? 0 : bits.size()) + definedTimes * 8);
            h.push_back(all ? 1 : 0);
            if (!all)
                h.insert(h.end(), bits.begin(), bits.end());
            h.push_back(0); // inline times
            for (const auto& file : files)
                if (file.mtime)
                    for (unsigned shift = 0; shift < 64; shift += 8)
                        h.push_back((Byte)(*file.mtime >> shift));
        }
        h.push_back(0);
        h.push_back(0);
        return h;
    }

    // 7z-specific variable-length integer encoding (matches C/7zArcIn.c ReadNumber).
    // Byte 0: upper bits encode byte count, lower bits may carry data.
    // Following bytes carry data from low to high.
    static void writeVarInt(std::vector<Byte>& buf, UInt64 v) {
        if (v < 0x80) {
            buf.push_back((Byte)v);
            return;
        }

        // Encoding specs: {firstByteBase, dataBitsInFirstByte}
        // N=2: 0x80 base, 6 data bits → max 0x3FFF
        // N=3: 0xC0 base, 5 data bits → max 0x1FFFFF
        // N=4: 0xE0 base, 4 data bits → max 0x0FFFFFFF
        // N=5: 0xF0 base, 3 data bits
        // N=6: 0xF8 base, 2 data bits
        // N=7: 0xFC base, 1 data bit
        // N=8: 0xFE base, 0 data bits
        // N=9: 0xFF base, 0 data bits
        struct Spec {
            Byte base;
            int dataBits;
        };
        static const Spec specs[] = {{0x80, 6}, {0xC0, 5}, {0xE0, 4}, {0xF0, 3},
                                     {0xF8, 2}, {0xFC, 1}, {0xFE, 0}, {0xFF, 0}};

        int N = -1; // numFollowing data bytes
        for (int n = 0; n < 8; n++) {
            int numDataBytes = n + 1;
            UInt64 maxVal = (((UInt64)1 << specs[n].dataBits) << (numDataBytes * 8)) - 1;
            if (v <= maxVal) {
                N = numDataBytes;
                break;
            }
        }
        if (N < 0)
            N = 8; // fallback for huge values

        int idx = N - 1; // index into specs
        Byte firstByte = specs[idx].base;
        int dataBits = specs[idx].dataBits;

        if (dataBits > 0) {
            UInt64 highMask = ((UInt64)1 << dataBits) - 1;
            Byte highPart = (Byte)((v >> (N * 8)) & highMask);
            firstByte |= highPart;
        }

        buf.push_back(firstByte);
        for (int i = 0; i < N; i++)
            buf.push_back((Byte)(v >> (i * 8)));
    }

    static void writeUInt64Raw(std::vector<Byte>& buf, UInt64 v) {
        Byte tmp[8];
        writeUInt64LE(tmp, v);
        buf.insert(buf.end(), tmp, tmp + 8);
    }
};

static struct Z7zWriterReg {
    Z7zWriterReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"7z", {"7z"}, "7z", {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, 0, true, 0, "7z archive"},
            nullptr, []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<Z7zWriterImpl>(); }, nullptr});
    }
} g_z7zWriterReg;

} // namespace
} // namespace lib7z::archive

void __z7z_writer_anchor() {}
