// 7zWriter.cpp - 7z archive writer with encryption support
// Creates 7z archives with optional AES-256-CBC encryption

#include "lib7z/codec/Coder.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/Stream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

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
    bool _solid = true, _explicitMethod = false;
    UInt32 _method = 0x21;
    static constexpr unsigned kNumCyclesPower = 19;

    struct FileEntry {
        std::string name;
        std::vector<Byte> data;
        bool isDir;
        std::optional<UInt64> mtime;
    };
    struct Pack {
        std::vector<Byte> bytes, properties;
        std::vector<SizeT> files;
        UInt64 unpacked = 0, aesSize = 0;
        UInt32 method = 0;
        bool encrypted = false;
        std::array<Byte, kAesSaltSize> salt{};
        std::array<Byte, kAesIvSize> iv{};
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
            std::fread(buf, 1, size, f);
            std::fclose(f);
            return;
        }
        for (SizeT i = 0; i < size; i++)
            buf[i] = (Byte)(std::rand() & 0xFF);
#endif
    }

    static void deriveKey(const Byte* password, SizeT passwordSize, const Byte* salt, SizeT saltSize, Byte* key) {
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
        bool headerEncryption = _headerEncryption, solid = _solid, explicitMethod = _explicitMethod;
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
                else
                    return ErrorCode::Unsupported;
                explicitMethod = true;
                continue;
            }
            return ErrorCode::Unsupported;
        }
        _password = std::move(password);
        _level = level;
        _headerEncryption = headerEncryption;
        _solid = solid;
        _method = method;
        _explicitMethod = explicitMethod;
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!outStream || (!callback && numItems))
            return ErrorCode::InvalidArg;

        std::vector<FileEntry> files;
        for (UInt32 i = 0; i < numItems; ++i) {
            Int32 newData = 1, newProps = 1;
            UInt32 idx = 0;
            Z7_TRY(callback->getUpdateItemInfo(i, &newData, &newProps, &idx));

            std::unique_ptr<io::SequentialReader> inStream;
            Z7_TRY(callback->getStream(i, &inStream));

            std::vector<Byte> fileData;
            Byte buf[65536];
            for (;;) {
                if (!inStream)
                    break;
                auto r = inStream->read(buf, sizeof(buf));
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (n == 0)
                    break;
                fileData.insert(fileData.end(), buf, buf + n);
            }

            FileEntry fe;
            std::string name = "file" + std::to_string(i);
            if (callback) {
                std::string n;
                if (callback->getArchiveName(i, &n))
                    name = std::move(n);
            }
            fe.name = std::move(name);
            fe.data = std::move(fileData);
            fe.isDir = !inStream;
            FileTime modified{};
            if (callback->getArchiveMTime(i, &modified))
                fe.mtime = time::toNtfs(modified);
            files.push_back(std::move(fe));
        }

        Z7_TRY(writeArchive(*outStream, files, callback));
        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }

  private:
    auto writeArchive(io::SequentialWriter& out, std::vector<FileEntry>& files, codec::IProgress* progress)
        -> VoidResult {
        if (_headerEncryption && _password.empty())
            return ErrorCode::InvalidArg;
        CrcGenerateTable();
        std::vector<Pack> packs;
        for (SizeT i = 0; i < files.size(); ++i)
            if (!files[i].data.empty()) {
                if (packs.empty() || !_solid)
                    packs.emplace_back();
                packs.back().files.push_back(i);
            }
        UInt64 packedSize = 0;
        for (auto& pack : packs) {
            if (progress && !progress->onProgress(nullptr, nullptr))
                return ErrorCode::ProgressAbort;
            std::vector<Byte> input;
            for (SizeT index : pack.files)
                input.insert(input.end(), files[index].data.begin(), files[index].data.end());
            pack.unpacked = input.size();
            pack.method = _level == 0 ? 0 : _method;
            if (pack.method) {
                auto encoder = core::CodecRegistry::instance().createEncoder(pack.method);
                if (!encoder)
                    return ErrorCode::Unsupported;
                codec::CoderProperty property{codec::CoderPropID::Level, UInt32(_level)};
                Z7_TRY(encoder->setProperties(&property, 1));
                io::MemoryReader source(input);
                io::MemoryWriter destination, properties;
                Z7_TRY(encoder->code(source, destination, input.size(), {}, progress));
                Z7_TRY(encoder->writeCoderProperties(properties));
                pack.properties = properties.takeBuffer();
                pack.bytes = destination.takeBuffer();
                if (!_explicitMethod && pack.bytes.size() >= input.size()) {
                    pack.method = 0;
                    pack.properties.clear();
                    pack.bytes = std::move(input);
                }
            } else
                pack.bytes = std::move(input);
            pack.aesSize = pack.bytes.size();
            pack.encrypted = !_password.empty();
            if (pack.encrypted) {
                pack.bytes = encryptAes(pack.bytes);
                std::copy(_salt, _salt + kAesSaltSize, pack.salt.begin());
                std::copy(_iv, _iv + kAesIvSize, pack.iv.begin());
            }
            packedSize += pack.bytes.size();
        }
        auto header = buildHeader(files, packs);

        std::vector<Byte> headerPack;
        std::vector<Byte> nextHeader = header;
        if (_headerEncryption) {
            // Inner metadata already captured the file stream's salt and IV.
            // Encrypting metadata generates an independent salt and IV.
            headerPack = encryptAes(header);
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
        Z7_TRY(out.writeExact(kSignature, sizeof(kSignature)));
        const Byte version[] = {0, 4};
        Z7_TRY(out.writeExact(version, sizeof(version)));
        Byte startHeader[24] = {};
        writeUInt64LE(startHeader + 4, packedSize + headerPack.size());
        writeUInt64LE(startHeader + 12, nextHeader.size());
        SetUi32(startHeader + 20, CrcCalc(nextHeader.data(), nextHeader.size()));
        SetUi32(startHeader, CrcCalc(startHeader + 4, 20));
        Z7_TRY(out.writeExact(startHeader, sizeof(startHeader)));
        for (const auto& pack : packs)
            Z7_TRY(out.writeExact(pack.bytes.data(), pack.bytes.size()));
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

    std::vector<Byte> encryptAes(const std::vector<Byte>& data) {
        if (data.empty())
            return {};

        randomBytes(_salt, kAesSaltSize);
        randomBytes(_iv, kAesIvSize);

        Byte key[kAesKeySize];
        auto password = text::passwordBytes(_password);
        deriveKey(password.data(), password.size(), _salt, kAesSaltSize, key);

        AesGenTables();

        constexpr unsigned kAesWords = AES_NUM_IVMRK_WORDS + 4;
        std::vector<Byte> aesBuf(kAesWords * sizeof(UInt32) + 32);
        uintptr_t addr = (uintptr_t)aesBuf.data();
        addr = (addr + 15) & ~(uintptr_t)15;
        UInt32* aes = (UInt32*)addr;

        Aes_SetKey_Enc(aes + 4, key, kAesKeySize);
        AesCbc_Init(aes, _iv);

        SizeT paddedSize = (data.size() + AES_BLOCK_SIZE - 1) & ~(SizeT)(AES_BLOCK_SIZE - 1);
        std::vector<Byte> padded(paddedSize, 0);
        std::memcpy(padded.data(), data.data(), data.size());

        size_t numBlocks = paddedSize / AES_BLOCK_SIZE;
        if (numBlocks > 0)
            AesCbc_Encode(aes, padded.data(), numBlocks);

        return padded;
    }

    std::vector<Byte> buildHeader(const std::vector<FileEntry>& files, const std::vector<Pack>& packs) {
        std::vector<Byte> h{0x01}; // Header
        SizeT emptyCount = 0;
        for (const auto& file : files)
            if (file.data.empty())
                ++emptyCount;
        if (!packs.empty()) {
            h.push_back(0x04); // MainStreamsInfo
            h.push_back(0x06);
            writeVarInt(h, 0);
            writeVarInt(h, packs.size());
            h.push_back(0x09);
            for (const auto& pack : packs)
                writeVarInt(h, pack.bytes.size());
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
                    if (pack.method == 0x21)
                        h.insert(h.end(), {0x21, 0x21});
                    else
                        h.insert(h.end(), {0x23, 3, 1, 1}); // LZMA
                    writeVarInt(h, pack.properties.size());
                    h.insert(h.end(), pack.properties.begin(), pack.properties.end());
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
                        writeVarInt(h, files[pack.files[i]].data.size());
            }
            h.push_back(0x0A);
            h.push_back(1); // per-file CRCs (no folder-level digest)
            for (const auto& pack : packs)
                for (SizeT index : pack.files) {
                    UInt32 crc = CrcCalc(files[index].data.data(), files[index].data.size());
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
                if (files[i].data.empty()) {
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
