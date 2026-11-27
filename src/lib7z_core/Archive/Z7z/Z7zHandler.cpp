// Z7zHandler.cpp — 7z archive handler via C/7z.h API
// Replaces: CPP/7zip/Archive/7z/7zHandler.cpp
// Uses SzArEx_Open for metadata + manual AES decode path for encrypted folders

#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include <cstring>
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/SubStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "../CryptoInit.h"
#include "7z.h"
#include "7zCrc.h"
#include "Aes.h"
#include "Alloc.h"
#include "Bra.h"
#include "CpuArch.h"
#include "Delta.h"
#include "Sha256.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <future>
#include <limits>
#include <new>
#include <string>
#include <thread>
#include <vector>

namespace lib7z::archive {
namespace {

// ================================================================
// ILookInStream adapter wrapping RandomAccessReader
// ================================================================
struct LookInStreamAdapter {
    ILookInStream vt;
    io::RandomAccessReader* reader;
    UInt64 pos;
    std::vector<Byte> buf;
    SizeT bufPos;
    SizeT bufSize;

    static constexpr SizeT kBufSize = 65536;
};

static SRes LookInStream_Look(ILookInStreamPtr p, const void** buf, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, LookInStreamAdapter, vt);
    if (self->bufPos >= self->bufSize) {
        if (*size == 0) {
            *buf = nullptr;
            return SZ_OK;
        }
        SizeT readSize = LookInStreamAdapter::kBufSize;
        if (*size > readSize)
            readSize = *size;
        self->buf.resize(readSize);
        auto r = self->reader->readAt(self->pos, self->buf.data(), readSize);
        if (!r)
            return SZ_ERROR_READ;
        self->bufSize = (SizeT)r.value();
        self->bufPos = 0;
        if (self->bufSize == 0) {
            *size = 0;
            return SZ_OK;
        }
    }
    *buf = self->buf.data() + self->bufPos;
    size_t avail = self->bufSize - self->bufPos;
    if (*size > avail)
        *size = avail;
    return SZ_OK;
}

static SRes LookInStream_Skip(ILookInStreamPtr p, size_t offset) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, LookInStreamAdapter, vt);
    self->bufPos += (SizeT)offset;
    self->pos += offset;
    return SZ_OK;
}

static SRes LookInStream_Read(ILookInStreamPtr p, void* buf, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, LookInStreamAdapter, vt);
    auto r = self->reader->readAt(self->pos, (Byte*)buf, *size);
    if (!r)
        return SZ_ERROR_READ;
    *size = (size_t)r.value();
    self->pos += *size;
    self->bufPos = self->bufSize;
    return SZ_OK;
}

static SRes LookInStream_Seek(ILookInStreamPtr p, Int64* pos, ESzSeek origin) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, LookInStreamAdapter, vt);
    switch (origin) {
    case SZ_SEEK_SET:
        self->pos = (UInt64)*pos;
        break;
    case SZ_SEEK_CUR:
        self->pos = (UInt64)((Int64)self->pos + *pos);
        break;
    case SZ_SEEK_END: {
        auto sz = self->reader->size();
        if (!sz)
            return SZ_ERROR_READ;
        self->pos = (UInt64)((Int64)sz.value() + *pos);
        break;
    }
    }
    *pos = (Int64)self->pos;
    self->bufPos = self->bufSize;
    return SZ_OK;
}

static void InitLookInStream(LookInStreamAdapter* a, io::RandomAccessReader* r) {
    a->vt.Look = LookInStream_Look;
    a->vt.Skip = LookInStream_Skip;
    a->vt.Read = LookInStream_Read;
    a->vt.Seek = LookInStream_Seek;
    a->reader = r;
    a->pos = 0;
    a->bufPos = 0;
    a->bufSize = 0;
}

// ================================================================
// 7z AES key derivation (PBKDF2-SHA256, matches old 7zAes.cpp)
// ================================================================
static constexpr unsigned k7zAesKeySize = 32;
static constexpr unsigned k7zAesSaltMax = 16;
static constexpr unsigned k7zAesIvMax = 16;

struct AesProps {
    Byte salt[k7zAesSaltMax];
    Byte iv[k7zAesIvMax];
    unsigned saltSize;
    unsigned ivSize;
    unsigned numCyclesPower; // iteration count = 1 << numCyclesPower, or 0x3F for simple concat
};

// Parse AES coder properties per 7z format:
//   byte[0]: flags (bits 0-5: numCyclesPower, bit 6: hasIv, bit 7: hasSalt)
//   byte[1]: (saltSize-1) << 4 | (ivSize-1)
//   byte[2..]: salt, iv
static bool parseAesProps(const Byte* data, SizeT size, AesProps& props) {
    std::memset(&props, 0, sizeof(props));
    if (size == 0)
        return true; // default props
    unsigned b0 = data[0];
    props.numCyclesPower = b0 & 0x3F;
    if ((b0 & 0xC0) == 0)
        return size == 1;
    if (size <= 1)
        return false;
    unsigned b1 = data[1];
    props.saltSize = ((b0 >> 7) & 1) + (b1 >> 4);
    props.ivSize = ((b0 >> 6) & 1) + (b1 & 0x0F);
    if (props.saltSize > k7zAesSaltMax || props.ivSize > k7zAesIvMax)
        return false;
    if (size != 2 + props.saltSize + props.ivSize)
        return false;
    const Byte* p = data + 2;
    for (unsigned i = 0; i < props.saltSize; i++)
        props.salt[i] = *p++;
    for (unsigned i = 0; i < props.ivSize; i++)
        props.iv[i] = *p++;
    return (props.numCyclesPower <= 24 || props.numCyclesPower == 0x3F);
}

static auto deriveKey(const AesProps& props, const Byte* password, SizeT passwordSize, Byte* key,
                      codec::IProgress* progress) -> VoidResult {
    if (props.numCyclesPower == 0x3F) {
        // Simple concatenation: Salt || Password || zeros
        unsigned pos = 0;
        for (unsigned i = 0; i < props.saltSize && pos < k7zAesKeySize; i++)
            key[pos++] = props.salt[i];
        for (SizeT i = 0; i < passwordSize && pos < k7zAesKeySize; i++)
            key[pos++] = password[i];
        for (; pos < k7zAesKeySize; pos++)
            key[pos] = 0;
    } else {
        // PBKDF2-SHA256 with 2^numCyclesPower iterations
        const unsigned kUnrPow = 6;
        UInt32 numUnroll = (UInt32)1 << (props.numCyclesPower <= kUnrPow ? props.numCyclesPower : kUnrPow);
        const SizeT bufBase = 8 + props.saltSize + passwordSize;
        std::vector<Byte> work(sizeof(CSha256) + (size_t)bufBase * numUnroll + bufBase);
        Byte* buf = work.data() + sizeof(CSha256);
        CSha256* sha = (CSha256*)(void*)work.data();

        std::memcpy(buf, props.salt, props.saltSize);
        std::memcpy(buf + props.saltSize, password, passwordSize);
        std::memset(buf + bufBase - 8, 0, 8);

        // Duplicate initial block for unrolled processing
        Byte* d = buf;
        for (UInt32 i = 1; i < numUnroll; i++) {
            d += bufBase;
            std::memcpy(d, buf, bufBase);
        }

        Sha256_Init(sha);
        UInt32 numRounds = (UInt32)1 << props.numCyclesPower;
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
            if ((r & 1023) == 0 && progress && !progress->onProgress(nullptr, nullptr))
                return ErrorCode::ProgressAbort;
        } while (r < numRounds);

        Sha256_Final(sha, key);
    }
    return {};
}

class FolderProgress : public codec::IProgress {
    IArchiveExtractCallback* _callback;
    ExtractPhase _phase = ExtractPhase::Decoding;
    UInt64 _expected = 0;

  public:
    explicit FolderProgress(IArchiveExtractCallback* callback) : _callback(callback) {}

    auto begin(ExtractPhase phase, UInt64 expected) -> VoidResult {
        _phase = phase;
        _expected = expected;
        return report(0);
    }

    auto report(UInt64 completed) -> VoidResult {
        if (_callback && !_callback->onExtractProgress(_phase, completed, _expected))
            return ErrorCode::ProgressAbort;
        return {};
    }

    auto onProgress(const UInt64*, const UInt64* output) -> bool override {
        return report(output && *output != UINT64_MAX ? *output : 0).has_value();
    }
};

static bool isBranchFilterMethod(UInt32 methodId) {
    return methodId == 3 || methodId == 0x0A || methodId == 0x0B || methodId == 0x3030103 ||
           methodId == 0x3030205 || methodId == 0x3030401 || methodId == 0x3030501 || methodId == 0x3030701 ||
           methodId == 0x3030805;
}

class AesCbcStreamReader : public io::SequentialReader {
    static constexpr SizeT kChunkSize = SizeT{1} << 20;
    io::SequentialReader& _input;
    UInt64 _remainingOut;
    std::vector<Byte> _aesStorage;
    UInt32* _aes = nullptr;
    std::vector<Byte> _bufStorage;
    Byte* _buf = nullptr;
    SizeT _pos = 0;
    SizeT _avail = 0;
    bool _eof = false;

  public:
    AesCbcStreamReader(io::SequentialReader& input, UInt64 expectedOut, const Byte* key, const AesProps& props)
        : _input(input),
          _remainingOut(expectedOut),
          _aesStorage((AES_NUM_IVMRK_WORDS + 4) * sizeof(UInt32) + 16),
          _bufStorage(kChunkSize + 16) {
        uintptr_t aesAddr = (reinterpret_cast<uintptr_t>(_aesStorage.data()) + 15) & ~uintptr_t{15};
        _aes = reinterpret_cast<UInt32*>(aesAddr);
        uintptr_t bufAddr = (reinterpret_cast<uintptr_t>(_bufStorage.data()) + 15) & ~uintptr_t{15};
        _buf = reinterpret_cast<Byte*>(bufAddr);

        Byte iv[AES_BLOCK_SIZE] = {};
        if (props.ivSize > 0)
            std::memcpy(iv, props.iv, props.ivSize);
        Aes_SetKey_Dec(_aes + 4, key, k7zAesKeySize);
        AesCbc_Init(_aes, iv);
    }

    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
        if (_remainingOut == 0 || size == 0)
            return SizeT{0};
        if (_pos == _avail && !_eof && (reinterpret_cast<uintptr_t>(buffer) & 15) == 0) {
            const SizeT direct = static_cast<SizeT>(std::min<UInt64>(size, _remainingOut)) & ~SizeT{15};
            if (direct) {
                SizeT got = 0;
                while (got < direct) {
                    auto read = _input.read(buffer + got, direct - got);
                    if (!read) return read.error();
                    if (!*read) { _eof = true; break; }
                    got += *read;
                }
                if (got % AES_BLOCK_SIZE) return ErrorCode::DataError;
                g_AesCbc_Decode(_aes, buffer, got / AES_BLOCK_SIZE);
                _remainingOut -= got;
                return got;
            }
        }
        if (_pos == _avail) {
            if (_eof)
                return SizeT{0};
            SizeT got = 0;
            while (got < kChunkSize) {
                auto r = _input.read(_buf + got, kChunkSize - got);
                if (!r)
                    return r.error();
                if (*r == 0) {
                    _eof = true;
                    break;
                }
                got += *r;
            }
            if (got == 0)
                return SizeT{0};
            if (got % AES_BLOCK_SIZE != 0)
                return ErrorCode::DataError;
            g_AesCbc_Decode(_aes, _buf, got / AES_BLOCK_SIZE);
            _pos = 0;
            _avail = got;
        }
        SizeT take = static_cast<SizeT>(std::min<UInt64>(size, std::min<UInt64>(_avail - _pos, _remainingOut)));
        std::memcpy(buffer, _buf + _pos, take);
        _pos += take;
        _remainingOut -= take;
        return take;
    }
};

class BranchFilterWriter : public io::SequentialWriter {
    static constexpr SizeT kWorkSize = SizeT{256} << 10;
    io::SequentialWriter& _out;
    UInt32 _methodId = 0;
    UInt32 _pc = 0;
    UInt32 _x86State = Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL;
    unsigned _delta = 1;
    Byte _deltaState[DELTA_STATE_SIZE] = {};
    std::vector<Byte> _workStorage;
    Byte* _work = nullptr;
    SizeT _tail = 0;

  public:
    explicit BranchFilterWriter(io::SequentialWriter& out) : _out(out), _workStorage(kWorkSize + 16) {
        uintptr_t addr = (reinterpret_cast<uintptr_t>(_workStorage.data()) + 15) & ~uintptr_t{15};
        _work = reinterpret_cast<Byte*>(addr);
    }

    auto init(UInt32 methodId, const Byte* props, unsigned propsSize) -> VoidResult {
        _methodId = methodId;
        _pc = 0;
        _x86State = Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL;
        _delta = 1;
        _tail = 0;
        switch (methodId) {
        case 0x03:
            if (propsSize != 1)
                return ErrorCode::DataError;
            _delta = static_cast<unsigned>(props[0]) + 1;
            Delta_Init(_deltaState);
            return {};
        case 0x3030103:
        case 0x0A:
            if (propsSize == 4) {
                _pc = GetUi32(props);
                if (_pc & 3)
                    return ErrorCode::DataError;
            } else if (propsSize != 0) {
                return ErrorCode::DataError;
            }
            return {};
        case 0x0B:
            if (propsSize == 4) {
                _pc = GetUi32(props);
                if (_pc & 1)
                    return ErrorCode::DataError;
            } else if (propsSize != 0) {
                return ErrorCode::DataError;
            }
            return {};
        case 0x3030501:
        case 0x3030701:
        case 0x3030205:
        case 0x3030805:
        case 0x3030401:
            if (propsSize != 0)
                return ErrorCode::DataError;
            return {};
        default:
            return ErrorCode::Unsupported;
        }
    }

    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        SizeT offset = 0;
        while (offset < size) {
            const SizeT slice = std::min(size - offset, kWorkSize - _tail);
            std::memcpy(_work + _tail, data + offset, slice);
            offset += slice;
            const SizeT total = _tail + slice;
            SizeT processed = 0;
            switch (_methodId) {
            case 0x03:
                Delta_Decode(_deltaState, _delta, _work, total);
                processed = total;
                break;
            case 0x3030103:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_ST_DEC(X86)(_work, total, _pc, &_x86State) - _work);
                break;
            case 0x3030501:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_DEC(ARM)(_work, total, _pc) - _work);
                break;
            case 0x3030701:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_DEC(ARMT)(_work, total, _pc) - _work);
                break;
            case 0x3030205:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_DEC_2(BranchConv_PPC)(_work, total, _pc) - _work);
                break;
            case 0x3030805:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_DEC(SPARC)(_work, total, _pc) - _work);
                break;
            case 0x3030401:
                processed = static_cast<SizeT>(Z7_BRANCH_CONV_DEC(IA64)(_work, total, _pc) - _work);
                break;
            case 0x0A:
                processed = static_cast<SizeT>(z7_BranchConv_ARM64_Dec(_work, total, _pc) - _work);
                break;
            case 0x0B:
                processed = static_cast<SizeT>(z7_BranchConv_RISCV_Dec(_work, total, _pc) - _work);
                break;
            default:
                return ErrorCode::Unsupported;
            }
            _pc += static_cast<UInt32>(processed);
            if (processed > 0)
                Z7_TRY(_out.writeExact(_work, processed));
            _tail = total - processed;
            if (_tail > 0 && processed > 0)
                std::memmove(_work, _work + processed, _tail);
        }
        return size;
    }

    auto flush() -> VoidResult override {
        if (_tail > 0) {
            Z7_TRY(_out.writeExact(_work, _tail));
            _tail = 0;
        }
        return _out.flush();
    }
};

// ================================================================
// Z7zReader: ArchiveReader implementation using C/7z.h API
// ================================================================
class Z7zReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    LookInStreamAdapter _lookAdapter;
    CSzArEx _db;
    bool _opened;
    std::string _password;
    bool _headerEncrypted = false;
    bool _hasEncryptedHeader = false;
    ErrorCode _headerError = ErrorCode::Ok;
    UInt32 _threads = 0;
    UInt32 _cachedFolder = UINT32_MAX;
    std::vector<Byte> _cachedData;

    struct FileInfo {
        std::string name;
        std::string rawName;
        UInt64 size;
        UInt64 packedSize;
        UInt32 crc;
        bool crcDefined;
        bool isDir;
        bool encrypted;
    };
    std::vector<FileInfo> _files;

    // Folder encryption info (indexed by folder index)
    std::vector<bool> _folderEncrypted;

  public:
    Z7zReader() : _opened(false) {
        static const bool crcInitialized = [] { CrcGenerateTable(); return true; }();
        (void)crcInitialized;
        prepareArchiveCrypto();
        SzArEx_Init(&_db);
    }

    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        for (UInt32 i = 0; i < numProps; ++i) {
            if (names && names[i] == "mt") {
                if (auto v = std::get_if<UInt32>(&values[i])) _threads = *v;
                else if (auto b = std::get_if<bool>(&values[i])) _threads = *b ? 0 : 1;
            }
            if (names && names[i] == "password") {
                if (auto s = std::get_if<std::string>(&values[i])) {
                    _password = *s;
                    _cachedFolder = UINT32_MAX;
                    _cachedData.clear();
                    continue;
                }
                return ErrorCode::InvalidArg;
            }
        }
        return {};
    }

    ~Z7zReader() override { SzArEx_Free(&_db, &g_Alloc); }

    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        _stream = std::move(stream);
        return openHeader();
    }

    auto isHeaderEncrypted() const -> bool override { return _headerEncrypted; }

    auto unlock(const std::string& password) -> VoidResult override {
        if (!_stream)
            return ErrorCode::InvalidArg;
        _password = password;
        _cachedFolder = UINT32_MAX;
        _cachedData.clear();
        if (_opened)
            return {};
        return openHeader();
    }

  private:
    auto openHeader() -> VoidResult {
        SzArEx_Free(&_db, &g_Alloc);
        SzArEx_Init(&_db);
        _opened = false;
        _files.clear();
        _folderEncrypted.clear();
        _headerEncrypted = false;
        _hasEncryptedHeader = false;
        _headerError = ErrorCode::Ok;
        InitLookInStream(&_lookAdapter, _stream.get());

        SRes res = SzArEx_OpenWithDecoder(&_db, &_lookAdapter.vt, &g_Alloc, &g_Alloc, decodeHeader, this);
        if (res != SZ_OK) {
            if (_headerError != ErrorCode::Ok)
                return _headerError;
            if (_hasEncryptedHeader && (res == SZ_ERROR_DATA || res == SZ_ERROR_CRC || res == SZ_ERROR_ARCHIVE)) {
                _headerEncrypted = true;
                _headerError = _password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
                return _headerError;
            }
            if (res == SZ_ERROR_NO_ARCHIVE)
                return ErrorCode::NoArchive;
            return ErrorCode::DataError;
        }

        // Check each folder for encryption (AES coder)
        _folderEncrypted.resize(_db.db.NumFolders);
        for (UInt32 fi = 0; fi < _db.db.NumFolders; fi++) {
            CSzFolder folder;
            CSzData sd;
            sd.Data = _db.db.CodersData + _db.db.FoCodersOffsets[fi];
            sd.Size = _db.db.FoCodersOffsets[fi + 1] - _db.db.FoCodersOffsets[fi];
            _folderEncrypted[fi] = false;
            if (SzGetNextFolderItem(&folder, &sd) == SZ_OK) {
                for (UInt32 ci = 0; ci < folder.NumCoders; ci++) {
                    if ((UInt32)folder.Coders[ci].MethodID == 0x6F10701) {
                        _folderEncrypted[fi] = true;
                        break;
                    }
                }
            }
        }

        // Build file list
        _files.clear();
        _files.reserve(_db.NumFiles);
        for (UInt32 i = 0; i < _db.NumFiles; i++) {
            FileInfo fi;
            fi.isDir = SzArEx_IsDir(&_db, i);
            fi.size = SzArEx_GetFileSize(&_db, i);
            fi.packedSize = 0;
            const UInt32 folderIndex = _db.FileToFolder[i];
            if (folderIndex < _db.db.NumFolders && _db.FolderToFile[folderIndex] == i) {
                const UInt32 startPack = _db.db.FoStartPackStreamIndex[folderIndex];
                const UInt32 endPack = _db.db.FoStartPackStreamIndex[folderIndex + 1];
                fi.packedSize = _db.db.PackPositions[endPack] - _db.db.PackPositions[startPack];
            }
            fi.crcDefined = SzBitWithVals_Check(&_db.CRCs, i);
            fi.crc = fi.crcDefined ? _db.CRCs.Vals[i] : 0;
            fi.encrypted = _hasEncryptedHeader ||
                           (_db.FileToFolder[i] < _folderEncrypted.size() && _folderEncrypted[_db.FileToFolder[i]]);

            // Get UTF-16 name and convert to UTF-8
            size_t nameLen = SzArEx_GetFileNameUtf16(&_db, i, nullptr);
            if (nameLen > 0) {
                std::vector<UInt16> wname(nameLen);
                SzArEx_GetFileNameUtf16(&_db, i, wname.data());
                for (size_t j = 0; j + 1 < nameLen; ++j) {
                    fi.rawName.push_back(static_cast<char>(wname[j] & 0xFF));
                    fi.rawName.push_back(static_cast<char>(wname[j] >> 8));
                }
                fi.name = text::utf16ToUtf8(wname.data(), nameLen - 1);
            }
            _files.push_back(std::move(fi));
        }
        _opened = true;
        _headerEncrypted = false;
        return {};
    }

  public:
    auto close() -> void override {
        SzArEx_Free(&_db, &g_Alloc);
        SzArEx_Init(&_db);
        _stream.reset();
        _files.clear();
        _folderEncrypted.clear();
        _opened = false;
        _cachedFolder = UINT32_MAX;
        _cachedData.clear();
        _headerEncrypted = false;
        _hasEncryptedHeader = false;
        _headerError = ErrorCode::Ok;
    }

    auto numItems() const -> UInt32 override { return (UInt32)_files.size(); }

    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        auto& fi = _files[index];
        ArchiveItem ai;
        ai.name = fi.name;
        ai.rawName = fi.rawName;
        ai.nameIsUnicode = true;
        ai.size = fi.size;
        ai.packedSize = fi.packedSize;
        ai.isDir = fi.isDir;
        if (fi.crcDefined)
            ai.crc = fi.crc;
        ai.encrypted = fi.encrypted;
        if (SzBitWithVals_Check(&_db.MTime, index)) {
            const auto& ticks = _db.MTime.Vals[index];
            ai.mTime = time::fromNtfs((UInt64)ticks.High << 32 | ticks.Low);
        }
        return ai;
    }

    auto extract(const UInt32* indices, UInt32 num, Int32 testMode, IArchiveExtractCallback* cb)
        -> VoidResult override {
        if (!_opened)
            return _headerError != ErrorCode::Ok ? _headerError : ErrorCode::Fail;
        bool extractAll = (num == 0xFFFFFFFF);
        if (extractAll)
            num = (UInt32)_files.size();

        // Threshold above which linear-chain folders stream directly to disk
        // (matching upstream CFolderOutStream) instead of materializing in RAM.
        constexpr UInt64 kStreamingFolderThreshold = UInt64{16} << 20;

        for (UInt32 i = 0; i < num;) {
            UInt32 idx = extractAll ? i : indices[i];
            if (idx >= _files.size())
                return ErrorCode::InvalidArg;
            if (_files[idx].encrypted && _password.empty())
                return ErrorCode::PasswordRequired;

            UInt32 folderIndex = _db.FileToFolder[idx];
            if (folderIndex >= _db.db.NumFolders) {
                std::unique_ptr<io::SequentialWriter> outStream;
                if (testMode == 0) {
                    Z7_TRY(cb->getStream(idx, &outStream, 0));
                }
                if (!_files[idx].isDir && _files[idx].size != 0)
                    return ErrorCode::DataError;
                if (cb)
                    Z7_TRY(cb->setOperationResult(0));
                ++i;
                continue;
            }

            const UInt32 threads = _threads ? _threads : std::max(1u, std::thread::hardware_concurrency());
            if (threads > 1 && _cachedFolder != folderIndex) {
                struct Job {
                    UInt32 folder, begin, end;
                    UInt64 start, packedSize;
                    std::vector<Byte> packed;
                    std::vector<ErrorCode> fileErrors;
                    std::future<Result<std::vector<Byte>>> result;
                };
                std::vector<Job> jobs;
                UInt64 footprint = 0;
                UInt32 cursor = i;
                while (cursor < num && jobs.size() < std::min<UInt32>(threads, 8)) {
                    const UInt32 first = extractAll ? cursor : indices[cursor];
                    if (first >= _files.size()) break;
                    const UInt32 f = _db.FileToFolder[first];
                    if (f >= _db.db.NumFolders || f == _cachedFolder ||
                        std::any_of(jobs.begin(), jobs.end(), [f](const auto& j) { return j.folder == f; })) break;
                    const auto& db = _db.db;
                    const UInt32 pack = db.FoStartPackStreamIndex[f];
                    if (db.FoStartPackStreamIndex[f + 1] != pack + 1) break;
                    const UInt64 packedSize = db.PackPositions[pack + 1] - db.PackPositions[pack];
                    const UInt64 unpackedSize = _db.UnpackPositions[_db.FolderToFile[f + 1]] -
                                                _db.UnpackPositions[_db.FolderToFile[f]];
                    if (packedSize > (UInt64{16} << 20) || unpackedSize >= kStreamingFolderThreshold) break;
                    CSzFolder folder{};
                    const Byte* properties = db.CodersData + db.FoCodersOffsets[f];
                    CSzData encoded{properties, db.FoCodersOffsets[f + 1] - db.FoCodersOffsets[f]};
                    if (SzGetNextFolderItem(&folder, &encoded) != SZ_OK || encoded.Size) break;
                    UInt64 cost = packedSize;
                    bool safe = folder.NumPackStreams == 1;
                    for (UInt32 c = 0; c < folder.NumCoders; ++c) {
                        const auto& coder = folder.Coders[c];
                        const UInt64 out = db.CoderUnpackSizes[db.FoToCoderUnpackSizes[f] + c];
                        if (out > (UInt64{16} << 20) || coder.NumStreams != 1) { safe = false; break; }
                        cost += out;
                        // Account for decoder dictionary and fixed stream buffers.
                        if (coder.MethodID == 0x21 && coder.PropsSize == 1) {
                            const unsigned prop = properties[coder.PropsOffset];
                            if (prop > 24) { safe = false; break; }
                            cost += (UInt64{2} | (prop & 1)) << (prop / 2 + 11);
                            cost += UInt64{2} << 20;
                        } else if (coder.MethodID != 0 && coder.MethodID != 0x6F10701 &&
                                   coder.MethodID != 3 && coder.MethodID != 0x3030103 &&
                                   coder.MethodID != 0x0A && coder.MethodID != 0x0B &&
                                   coder.MethodID != 0x3030205 && coder.MethodID != 0x3030401 &&
                                   coder.MethodID != 0x3030501 && coder.MethodID != 0x3030701 &&
                                   coder.MethodID != 0x3030805) { safe = false; break; }
                    }
                    if (!safe || cost > (UInt64{64} << 20) - footprint) break;
                    UInt32 end = cursor + 1;
                    UInt32 previous = first;
                    while (end < num) {
                        const UInt32 next = extractAll ? end : indices[end];
                        if (next >= _files.size() || next <= previous || _db.FileToFolder[next] != f) break;
                        previous = next;
                        ++end;
                    }
                    jobs.push_back(Job{f, cursor, end, db.PackPositions[pack], packedSize, {}, std::vector<ErrorCode>(end - cursor, ErrorCode::Ok), {}});
                    footprint += cost;
                    cursor = end;
                }
                if (jobs.size() > 1) {
                    std::vector<Byte>().swap(_cachedData);
                    _cachedFolder = UINT32_MAX;
                    prepareArchiveCrypto();
                    for (auto& job : jobs) {
                        job.packed.resize(static_cast<size_t>(job.packedSize));
                        if (cb && !cb->onExtractProgress(ExtractPhase::Reading, 0, job.packedSize))
                            return ErrorCode::ProgressAbort;
                        for (size_t done = 0; done < job.packed.size();) {
                            auto read = _stream->readAt(_db.dataPos + job.start + done,
                                                       job.packed.data() + done, job.packed.size() - done);
                            if (!read) return read.error();
                            if (!*read) return ErrorCode::UnexpectedEnd;
                            done += *read;
                        }
                        if (cb && !cb->onExtractProgress(ExtractPhase::Reading, job.packedSize, job.packedSize))
                            return ErrorCode::ProgressAbort;
                    }
                    for (auto& job : jobs) {
                        auto* task = &job;
                        job.result = std::async(std::launch::async, [this, task, extractAll, indices] {
                            auto decoded = decodeFolder(_db.db, task->folder, _db.dataPos, false, nullptr, &task->packed);
                            if (decoded) {
                                for (UInt32 k = task->begin; k < task->end; ++k) {
                                    const UInt32 file = extractAll ? k : indices[k];
                                    auto checked = writeFilePortion(task->folder, file, *decoded, nullptr, 1);
                                    if (!checked) task->fileErrors[k - task->begin] = checked.error();
                                }
                            }
                            return decoded;
                        });
                    }
                    for (auto& job : jobs) {
                        auto decoded = job.result.get();
                        for (UInt32 k = job.begin; k < job.end; ++k) {
                            const UInt32 file = extractAll ? k : indices[k];
                            std::unique_ptr<io::SequentialWriter> out;
                            if (testMode == 0) Z7_TRY(cb->getStream(file, &out, 0));
                            if (!decoded) return decoded.error();
                            if (job.fileErrors[k - job.begin] != ErrorCode::Ok) return job.fileErrors[k - job.begin];
                            Z7_TRY(writeFilePortion(job.folder, file, *decoded, out.get(), testMode));
                            if (cb) Z7_TRY(cb->setOperationResult(0));
                        }
                    }
                    i = cursor;
                    continue;
                }
            }

            // Collect a contiguous strictly-increasing batch belonging to this folder
            // (including any interleaved empty files/dirs so solid folders decode once).
            UInt32 batchEnd = i + 1;
            UInt32 prevIdx = idx;
            while (batchEnd < num) {
                UInt32 nextIdx = extractAll ? batchEnd : indices[batchEnd];
                if (nextIdx >= _files.size() || nextIdx <= prevIdx)
                    break;
                UInt32 nextFolder = _db.FileToFolder[nextIdx];
                if (nextFolder != folderIndex && nextFolder < _db.db.NumFolders)
                    break;
                if (nextFolder >= _db.db.NumFolders && nextIdx >= _db.FolderToFile[folderIndex + 1])
                    break;
                if (_files[nextIdx].encrypted && _password.empty())
                    return ErrorCode::PasswordRequired;
                prevIdx = nextIdx;
                ++batchEnd;
            }

            const UInt64 folderUnpackSize = _db.UnpackPositions[_db.FolderToFile[folderIndex + 1]] -
                                            _db.UnpackPositions[_db.FolderToFile[folderIndex]];

            if (_cachedFolder != folderIndex && folderUnpackSize > kStreamingFolderThreshold) {
                std::vector<UInt32> batch;
                batch.reserve(batchEnd - i);
                for (UInt32 k = i; k < batchEnd; ++k)
                    batch.push_back(extractAll ? k : indices[k]);

                std::vector<Byte>().swap(_cachedData);
                _cachedFolder = UINT32_MAX;
                auto streamed = tryDecodeFolderStreaming(folderIndex, batch, testMode, cb);
                if (streamed.has_value()) {
                    if (streamed.value()) {
                        i = batchEnd;
                        continue;
                    }
                    // Not a linear streamable folder (e.g. BCJ2): fall back to buffered DAG decode below.
                } else {
                    return streamed.error();
                }
            }

            // Buffered path for small folders (<16 MiB), repeated small-folder cache hits, or BCJ2.
            for (UInt32 k = i; k < batchEnd; ++k) {
                UInt32 curIdx = extractAll ? k : indices[k];
                if (_files[curIdx].encrypted && _password.empty())
                    return ErrorCode::PasswordRequired;
                std::unique_ptr<io::SequentialWriter> outStream;
                if (testMode == 0) {
                    Z7_TRY(cb->getStream(curIdx, &outStream, 0));
                }
                UInt32 curFolder = _db.FileToFolder[curIdx];
                if (curFolder >= _db.db.NumFolders) {
                    if (!_files[curIdx].isDir && _files[curIdx].size != 0)
                        return ErrorCode::DataError;
                    if (cb)
                        Z7_TRY(cb->setOperationResult(0));
                    continue;
                }
                if (_cachedFolder != curFolder) {
                    std::vector<Byte>().swap(_cachedData);
                    _cachedFolder = UINT32_MAX;
                    auto result = decodeFolder(_db.db, curFolder, _db.dataPos, false, cb);
                    if (!result)
                        return result.error();
                    _cachedData = std::move(result.value());
                    _cachedFolder = curFolder;
                }
                if (cb && !cb->onExtractProgress(ExtractPhase::Writing, 0, _files[curIdx].size))
                    return ErrorCode::ProgressAbort;
                Z7_TRY(writeFilePortion(curFolder, curIdx, _cachedData, outStream.get(), testMode));
                if (cb)
                    Z7_TRY(cb->setOperationResult(0));
            }
            i = batchEnd;
        }
        return {};
    }

  private:
    class FolderOutStream : public io::SequentialWriter {
        const CSzArEx& _db;
        const std::vector<FileInfo>& _files;
        UInt32 _folderIndex;
        UInt32 _folderEnd;
        UInt64 _expectedFolderSize;
        bool _folderEncrypted;
        Int32 _testMode;
        IArchiveExtractCallback* _cb;
        const std::vector<UInt32>& _requested;

        UInt32 _curFile;
        size_t _reqPos = 0;
        bool _fileOpened = false;
        std::unique_ptr<io::SequentialWriter> _curOut;
        UInt64 _fileRemaining = 0;
        UInt32 _fileCrc = CRC_INIT_VAL;
        bool _checkFolderCrc = false;
        UInt32 _folderCrc = CRC_INIT_VAL;
        UInt64 _totalWritten = 0;
        ErrorCode _error = ErrorCode::Ok;

        auto fail(ErrorCode err) -> ErrorCode {
            if (_error == ErrorCode::Ok)
                _error = err;
            _curOut.reset();
            return _error;
        }

        auto emitEmptyOrDir(UInt32 idx) -> VoidResult {
            if (!_files[idx].isDir && _files[idx].size != 0)
                return fail(ErrorCode::DataError);
            if (_testMode == 0 && _cb) {
                std::unique_ptr<io::SequentialWriter> out;
                auto r = _cb->getStream(idx, &out, 0);
                if (!r)
                    return fail(r.error());
            }
            if (_cb) {
                auto r = _cb->setOperationResult(0);
                if (!r)
                    return fail(r.error());
            }
            return {};
        }

        auto emitInterleavedBefore(UInt32 limitFile) -> VoidResult {
            while (_reqPos < _requested.size() && _requested[_reqPos] < limitFile) {
                Z7_TRY(emitEmptyOrDir(_requested[_reqPos]));
                ++_reqPos;
            }
            return {};
        }

        auto advanceToNextDataFile() -> VoidResult {
            while (_curFile < _folderEnd) {
                Z7_TRY(emitInterleavedBefore(_curFile));
                const bool wanted = _reqPos < _requested.size() && _requested[_reqPos] == _curFile;
                if (_db.FileToFolder[_curFile] != _folderIndex) {
                    if (wanted) {
                        Z7_TRY(emitEmptyOrDir(_curFile));
                        ++_reqPos;
                    }
                    ++_curFile;
                    continue;
                }
                const UInt64 fileSize = _db.UnpackPositions[_curFile + 1] - _db.UnpackPositions[_curFile];
                if (fileSize == 0) {
                    if (wanted) {
                        Z7_TRY(emitEmptyOrDir(_curFile));
                        ++_reqPos;
                    }
                    ++_curFile;
                    continue;
                }
                _fileRemaining = fileSize;
                _fileCrc = CRC_INIT_VAL;
                _fileOpened = false;
                return {};
            }
            return {};
        }

      public:
        FolderOutStream(const CSzArEx& db, const std::vector<FileInfo>& files, UInt32 folderIndex,
                        UInt64 expectedFolderSize, bool folderEncrypted, Int32 testMode, IArchiveExtractCallback* cb,
                        const std::vector<UInt32>& requested)
            : _db(db),
              _files(files),
              _folderIndex(folderIndex),
              _folderEnd(db.FolderToFile[folderIndex + 1]),
              _expectedFolderSize(expectedFolderSize),
              _folderEncrypted(folderEncrypted),
              _testMode(testMode),
              _cb(cb),
              _requested(requested),
              _curFile(db.FolderToFile[folderIndex]),
              _checkFolderCrc(SzBitWithVals_Check(&db.db.FolderCRCs, folderIndex) != 0) {}

        auto error() const -> ErrorCode { return _error; }

        auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
            if (_error != ErrorCode::Ok)
                return _error;
            if (size > _expectedFolderSize - _totalWritten)
                return fail(ErrorCode::DataError);
            if (_checkFolderCrc)
                _folderCrc = CrcUpdate(_folderCrc, data, size);
            _totalWritten += size;

            SizeT pos = 0;
            while (pos < size) {
                if (_fileRemaining == 0) {
                    auto adv = advanceToNextDataFile();
                    if (!adv)
                        return adv.error();
                    if (_fileRemaining == 0)
                        break;
                }
                const bool wanted = _reqPos < _requested.size() && _requested[_reqPos] == _curFile;
                if (wanted && !_fileOpened) {
                    if (_testMode == 0 && _cb) {
                        auto r = _cb->getStream(_curFile, &_curOut, 0);
                        if (!r)
                            return fail(r.error());
                    }
                    _fileOpened = true;
                }
                const SizeT take = static_cast<SizeT>(std::min<UInt64>(size - pos, _fileRemaining));
                if (wanted) {
                    if (SzBitWithVals_Check(&_db.CRCs, _curFile))
                        _fileCrc = CrcUpdate(_fileCrc, data + pos, take);
                    if (_curOut) {
                        auto w = _curOut->writeExact(data + pos, take);
                        if (!w)
                            return fail(w.error());
                    }
                }
                pos += take;
                _fileRemaining -= take;
                if (_fileRemaining == 0) {
                    if (wanted) {
                        if (SzBitWithVals_Check(&_db.CRCs, _curFile) &&
                            CRC_GET_DIGEST(_fileCrc) != _db.CRCs.Vals[_curFile]) {
                            return fail(_folderEncrypted ? ErrorCode::WrongPassword : ErrorCode::CRCError);
                        }
                        _curOut.reset();
                        if (_cb) {
                            auto r = _cb->setOperationResult(0);
                            if (!r)
                                return fail(r.error());
                        }
                        ++_reqPos;
                    }
                    ++_curFile;
                }
            }
            return size;
        }

        auto finish() -> VoidResult {
            if (_error != ErrorCode::Ok)
                return _error;
            if (_totalWritten != _expectedFolderSize)
                return fail(ErrorCode::DataError);
            if (_checkFolderCrc && CRC_GET_DIGEST(_folderCrc) != _db.db.FolderCRCs.Vals[_folderIndex])
                return fail(_folderEncrypted ? ErrorCode::WrongPassword : ErrorCode::CRCError);
            while (_curFile < _folderEnd) {
                Z7_TRY(emitInterleavedBefore(_curFile));
                if (_reqPos < _requested.size() && _requested[_reqPos] == _curFile) {
                    Z7_TRY(emitEmptyOrDir(_curFile));
                    ++_reqPos;
                }
                ++_curFile;
            }
            while (_reqPos < _requested.size()) {
                Z7_TRY(emitEmptyOrDir(_requested[_reqPos]));
                ++_reqPos;
            }
            return {};
        }
    };

    // Streaming linear-chain folder decode (SubReader -> optional 7zAES -> Codec -> optional Filters -> FolderOutStream).
    // Returns true if handled via streaming, false if caller should fall back to buffered DAG decodeFolder().
    auto tryDecodeFolderStreaming(UInt32 folderIndex, const std::vector<UInt32>& requested, Int32 testMode,
                                  IArchiveExtractCallback* callback) -> Result<bool> try {
        const CSzAr& db = _db.db;
        const UInt64 dataPosition = _db.dataPos;
        if (folderIndex >= db.NumFolders)
            return ErrorCode::InvalidArg;

        CSzFolder folder{};
        const Byte* properties = db.CodersData + db.FoCodersOffsets[folderIndex];
        CSzData encoded{properties, db.FoCodersOffsets[folderIndex + 1] - db.FoCodersOffsets[folderIndex]};
        if (SzGetNextFolderItem(&folder, &encoded) != SZ_OK || encoded.Size)
            return ErrorCode::DataError;
        if (db.FoToCoderUnpackSizes[folderIndex + 1] - db.FoToCoderUnpackSizes[folderIndex] != folder.NumCoders)
            return ErrorCode::DataError;
        if (folder.NumPackStreams != 1 || folder.NumCoders == 0 || folder.UnpackStream >= folder.NumCoders)
            return false;

        // Verify strictly linear single-input chain from pack stream 0 to folder.UnpackStream.
        for (UInt32 i = 0; i < folder.NumCoders; ++i) {
            if (folder.Coders[i].NumStreams != 1)
                return false;
        }
        std::vector<Int32> inCoder(folder.NumCoders, -1);
        for (UInt32 i = 0; i < folder.NumBonds; ++i) {
            const auto& b = folder.Bonds[i];
            if (b.InIndex >= folder.NumCoders || b.OutIndex >= folder.NumCoders || inCoder[b.InIndex] >= 0)
                return false;
            inCoder[b.InIndex] = static_cast<Int32>(b.OutIndex);
        }
        const UInt32 packTarget = folder.PackStreams[0];
        if (packTarget >= folder.NumCoders || inCoder[packTarget] >= 0)
            return false;

        // Walk backward from UnpackStream to packTarget, then reverse to get pack->output order.
        std::vector<UInt32> chain;
        chain.reserve(folder.NumCoders);
        std::vector<bool> seen(folder.NumCoders, false);
        Int32 cur = static_cast<Int32>(folder.UnpackStream);
        while (cur >= 0) {
            if (seen[static_cast<size_t>(cur)])
                return ErrorCode::DataError;
            seen[static_cast<size_t>(cur)] = true;
            chain.push_back(static_cast<UInt32>(cur));
            if (static_cast<UInt32>(cur) == packTarget)
                break;
            cur = inCoder[static_cast<size_t>(cur)];
        }
        if (chain.size() != folder.NumCoders || chain.back() != packTarget)
            return false;
        std::reverse(chain.begin(), chain.end());

        // Partition chain into: [optional leading 7zAES] -> [0 or 1 stream codec] -> [0+ branch filters].
        size_t pos = 0;
        Int32 aesIdx = -1;
        if (pos < chain.size() && folder.Coders[chain[pos]].MethodID == 0x6F10701) {
            aesIdx = static_cast<Int32>(chain[pos]);
            ++pos;
        }
        Int32 codecIdx = -1;
        while (pos < chain.size() && folder.Coders[chain[pos]].MethodID == 0)
            ++pos;
        if (pos < chain.size() && !isBranchFilterMethod(folder.Coders[chain[pos]].MethodID)) {
            if (folder.Coders[chain[pos]].MethodID == 0x6F10701)
                return false;
            codecIdx = static_cast<Int32>(chain[pos]);
            ++pos;
        }
        std::vector<UInt32> filterIndices;
        for (; pos < chain.size(); ++pos) {
            const UInt32 mid = folder.Coders[chain[pos]].MethodID;
            if (mid == 0)
                continue;
            if (!isBranchFilterMethod(mid))
                return false;
            filterIndices.push_back(chain[pos]);
        }

        const bool encrypted = aesIdx >= 0;
        if (encrypted && _password.empty())
            return ErrorCode::PasswordRequired;

        auto streamSize = _stream->size();
        if (!streamSize)
            return streamSize.error();
        const UInt32 globalPack = db.FoStartPackStreamIndex[folderIndex];
        if (globalPack >= db.NumPackStreams)
            return ErrorCode::DataError;
        const UInt64 packStart = db.PackPositions[globalPack];
        const UInt64 packEnd = db.PackPositions[globalPack + 1];
        if (packEnd < packStart || dataPosition > streamSize.value() ||
            packEnd > streamSize.value() - dataPosition ||
            dataPosition + packStart > static_cast<UInt64>(std::numeric_limits<Int64>::max()))
            return ErrorCode::DataError;
        const UInt64 packSize = packEnd - packStart;

        auto unpackSize = [&](UInt32 coder) {
            return db.CoderUnpackSizes[db.FoToCoderUnpackSizes[folderIndex] + coder];
        };
        const UInt64 folderExpected = unpackSize(folder.UnpackStream);

        FolderProgress progress(callback);
        Z7_TRY(progress.begin(ExtractPhase::Reading, packSize));
        io::SubReader packReader(*_stream, dataPosition + packStart, packSize);
        io::SequentialReader* activeReader = &packReader;
        UInt64 activeInSize = packSize;

        std::unique_ptr<AesCbcStreamReader> aesReader;
        if (aesIdx >= 0) {
            const auto& ac = folder.Coders[static_cast<UInt32>(aesIdx)];
            AesProps aes{};
            if (!parseAesProps(properties + ac.PropsOffset, ac.PropsSize, aes))
                return ErrorCode::Unsupported;
            if (packSize % AES_BLOCK_SIZE != 0)
                return ErrorCode::DataError;
            const UInt64 aesExpected = unpackSize(static_cast<UInt32>(aesIdx));
            if (aesExpected > packSize)
                return ErrorCode::DataError;
            Z7_TRY(progress.begin(ExtractPhase::Decrypting, 0));
            auto password = text::passwordBytes(_password);
            Byte key[k7zAesKeySize];
            Z7_TRY(deriveKey(aes, password.data(), password.size(), key, callback ? &progress : nullptr));
            aesReader = std::make_unique<AesCbcStreamReader>(packReader, aesExpected, key, aes);
            activeReader = aesReader.get();
            activeInSize = aesExpected;
        }

        FolderOutStream folderOut(_db, _files, folderIndex, folderExpected, encrypted, testMode, callback, requested);
        io::SequentialWriter* activeWriter = &folderOut;
        std::vector<std::unique_ptr<BranchFilterWriter>> filters;
        filters.reserve(filterIndices.size());
        // Wrap filters in reverse order so the first filter runs first on decoded bytes.
        for (auto it = filterIndices.rbegin(); it != filterIndices.rend(); ++it) {
            const auto& fc = folder.Coders[*it];
            auto fw = std::make_unique<BranchFilterWriter>(*activeWriter);
            Z7_TRY(fw->init(fc.MethodID, properties + fc.PropsOffset, fc.PropsSize));
            activeWriter = fw.get();
            filters.push_back(std::move(fw));
        }

        Z7_TRY(progress.begin(ExtractPhase::Decoding, folderExpected));
        VoidResult runRes{};
        if (codecIdx >= 0) {
            const auto& cc = folder.Coders[static_cast<UInt32>(codecIdx)];
            auto decoder = core::CodecRegistry::instance().createDecoder(cc.MethodID);
            if (!decoder)
                return ErrorCode::Unsupported;
            Z7_TRY(decoder->setDecoderProperties(properties + cc.PropsOffset, cc.PropsSize));
            Z7_TRY(decoder->setNumThreads(std::max(1u, std::thread::hardware_concurrency())));
            if constexpr (sizeof(size_t) == 8)
                Z7_TRY(decoder->setMemLimit(UInt64{4} << 30));
            const UInt64 codecExpected = unpackSize(static_cast<UInt32>(codecIdx));
            runRes = decoder->code(*activeReader, *activeWriter, activeInSize, codecExpected,
                                   callback ? &progress : nullptr);
        } else {
            // Copy-only (or AES + Copy / Copy + Filter) streaming path.
            std::vector<Byte> buf(SizeT{256} << 10);
            UInt64 copied = 0;
            while (copied < folderExpected) {
                const SizeT chunk = static_cast<SizeT>(std::min<UInt64>(folderExpected - copied, buf.size()));
                auto r = activeReader->read(buf.data(), chunk);
                if (!r) {
                    runRes = r.error();
                    break;
                }
                if (*r == 0) {
                    runRes = ErrorCode::UnexpectedEnd;
                    break;
                }
                auto w = activeWriter->writeExact(buf.data(), *r);
                if (!w) {
                    runRes = w.error();
                    break;
                }
                copied += *r;
                auto pr = progress.report(copied);
                if (!pr) {
                    runRes = pr.error();
                    break;
                }
            }
        }

        if (runRes)
            runRes = activeWriter->flush();
        if (!runRes) {
            const ErrorCode err = folderOut.error() != ErrorCode::Ok ? folderOut.error() : runRes.error();
            if (encrypted &&
                (err == ErrorCode::DataError || err == ErrorCode::CRCError || err == ErrorCode::UnexpectedEnd))
                return ErrorCode::WrongPassword;
            return err;
        }
        Z7_TRY(folderOut.finish());
        Z7_TRY(progress.report(folderExpected));
        return true;
    } catch (const std::bad_alloc&) {
        return ErrorCode::OutOfMemory;
    }
    static SRes decodeHeader(const CSzAr* db, UInt32 folder, UInt64 dataPosition, Byte* output, size_t outputSize,
                             void* context) {
        try {
            auto* self = static_cast<Z7zReader*>(context);
            auto result = self->decodeFolder(*db, folder, dataPosition, true);
            if (!result || result.value().size() != outputSize) {
                const auto error = result ? ErrorCode::DataError : result.error();
                if (self->_hasEncryptedHeader && (error == ErrorCode::PasswordRequired ||
                                                  error == ErrorCode::WrongPassword || error == ErrorCode::DataError ||
                                                  error == ErrorCode::CRCError || error == ErrorCode::UnexpectedEnd)) {
                    self->_headerEncrypted = true;
                    self->_headerError =
                        self->_password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
                }
                return SZ_ERROR_DATA;
            }
            if (outputSize)
                std::memcpy(output, result.value().data(), outputSize);
            return SZ_OK;
        } catch (...) { return SZ_ERROR_FAIL; }
    }

    // Execute folder bindings by stream index, independent of coder order.
    // The C parser supplies bounded metadata; codecs and filters remain modern
    // C++ objects backed by the existing C algorithms.
    auto decodeFolder(const CSzAr& db, UInt32 folderIndex, UInt64 dataPosition, bool header = false,
                      IArchiveExtractCallback* callback = nullptr, std::vector<Byte>* preloaded = nullptr) -> Result<std::vector<Byte>> try {
        FolderProgress progress(callback);
        if (folderIndex >= db.NumFolders)
            return ErrorCode::InvalidArg;
        CSzFolder folder{};
        const Byte* properties = db.CodersData + db.FoCodersOffsets[folderIndex];
        CSzData encoded{properties, db.FoCodersOffsets[folderIndex + 1] - db.FoCodersOffsets[folderIndex]};
        if (SzGetNextFolderItem(&folder, &encoded) != SZ_OK || encoded.Size)
            return ErrorCode::DataError;
        bool encrypted = false;
        for (UInt32 i = 0; i < folder.NumCoders; ++i) {
            if (folder.Coders[i].MethodID == 0x6F10701)
                encrypted = true;
        }
        if (encrypted && header)
            _hasEncryptedHeader = true;
        if (encrypted && _password.empty())
            return ErrorCode::PasswordRequired;
        if (db.FoToCoderUnpackSizes[folderIndex + 1] - db.FoToCoderUnpackSizes[folderIndex] != folder.NumCoders)
            return ErrorCode::DataError;
        std::vector<UInt32> inputStart(folder.NumCoders + 1, 0);
        for (UInt32 i = 0; i < folder.NumCoders; ++i) {
            if (!folder.Coders[i].NumStreams || folder.Coders[i].NumStreams > 4)
                return ErrorCode::Unsupported;
            inputStart[i + 1] = inputStart[i] + folder.Coders[i].NumStreams;
        }
        struct Source {
            Int32 coder = -1;
            Int32 pack = -1;
        };
        std::vector<Source> sources(inputStart.back());
        for (UInt32 i = 0; i < folder.NumBonds; ++i) {
            const auto& bond = folder.Bonds[i];
            if (bond.InIndex >= sources.size() || bond.OutIndex >= folder.NumCoders)
                return ErrorCode::DataError;
            sources[bond.InIndex].coder = (Int32)bond.OutIndex;
        }
        for (UInt32 i = 0; i < folder.NumPackStreams; ++i) {
            if (folder.PackStreams[i] >= sources.size())
                return ErrorCode::DataError;
            sources[folder.PackStreams[i]].pack = (Int32)i;
        }
        std::vector<UInt32> packRefs(folder.NumPackStreams, 0), outputRefs(folder.NumCoders, 0);
        for (const auto& source : sources) {
            if (source.coder >= 0)
                ++outputRefs[(UInt32)source.coder];
            else if (source.pack >= 0)
                ++packRefs[(UInt32)source.pack];
        }
        if (folder.UnpackStream >= folder.NumCoders)
            return ErrorCode::DataError;
        ++outputRefs[folder.UnpackStream]; // Retain the final output for CRC and the caller.
        std::vector<std::vector<Byte>> packed(folder.NumPackStreams), outputs(folder.NumCoders);
        std::vector<bool> loaded(folder.NumPackStreams, false);
        std::vector<Byte> state(folder.NumCoders, 0);
        if (preloaded) {
            if (folder.NumPackStreams != 1) return ErrorCode::Unsupported;
            packed[0] = std::move(*preloaded);
            loaded[0] = true;
        }
        auto streamSize = preloaded ? Result<UInt64>{UInt64{0}} : _stream->size();
        if (!streamSize)
            return streamSize.error();
        auto unpackSize = [&](UInt32 coder) {
            return db.CoderUnpackSizes[db.FoToCoderUnpackSizes[folderIndex] + coder];
        };
        std::function<VoidResult(UInt32)> evaluate = [&](UInt32 index) -> VoidResult {
            if (index >= folder.NumCoders || state[index] == 1)
                return ErrorCode::DataError;
            if (state[index] == 2)
                return {};
            state[index] = 1;
            const auto& coder = folder.Coders[index];
            std::vector<std::vector<Byte>*> inputs;
            for (UInt32 stream = inputStart[index]; stream < inputStart[index + 1]; ++stream) {
                const auto& source = sources[stream];
                if (source.coder >= 0) {
                    Z7_TRY(evaluate((UInt32)source.coder));
                    inputs.push_back(&outputs[(UInt32)source.coder]);
                } else if (source.pack >= 0) {
                    UInt32 pack = (UInt32)source.pack;
                    if (!loaded[pack]) {
                        UInt32 global = db.FoStartPackStreamIndex[folderIndex] + pack;
                        if (global >= db.NumPackStreams)
                            return ErrorCode::DataError;
                        UInt64 start = db.PackPositions[global], end = db.PackPositions[global + 1];
                        if (end < start || dataPosition > streamSize.value() ||
                            end > streamSize.value() - dataPosition || end - start > SIZE_MAX ||
                            dataPosition + start > (UInt64)std::numeric_limits<Int64>::max())
                            return ErrorCode::DataError;
                        packed[pack].resize((SizeT)(end - start));
                        Z7_TRY(progress.begin(ExtractPhase::Reading, end - start));
                        for (SizeT done = 0; done < packed[pack].size();) {
                            const SizeT chunk = std::min(packed[pack].size() - done, SizeT{1 << 20});
                            auto read = _stream->readAt(dataPosition + start + done, packed[pack].data() + done, chunk);
                            if (!read)
                                return read.error();
                            if (!*read)
                                return ErrorCode::UnexpectedEnd;
                            done += *read;
                            Z7_TRY(progress.report(done));
                        }
                        loaded[pack] = true;
                    }
                    inputs.push_back(&packed[pack]);
                } else
                    return ErrorCode::DataError;
            }
            UInt64 expected = unpackSize(index);
            if (expected > SIZE_MAX || expected > std::vector<Byte>().max_size())
                return ErrorCode::OutOfMemory;
            auto configureDecoder = [&](codec::ICoder& decoder) -> VoidResult {
                if (!preloaded && !header && expected >= (UInt64{1} << 20)) {
                    Z7_TRY(decoder.setNumThreads(std::max(1u, std::thread::hardware_concurrency())));
                    if constexpr (sizeof(size_t) == 8)
                        Z7_TRY(decoder.setMemLimit(UInt64{4} << 30));
                }
                return {};
            };
            auto& result = outputs[index];
            const bool aesCoder = coder.MethodID == 0x6F10701;
            Z7_TRY(
                progress.begin(aesCoder ? ExtractPhase::Decrypting : ExtractPhase::Decoding, aesCoder ? 0 : expected));
            if (coder.MethodID == 0x303011B) {
                if (inputs.size() != 4)
                    return ErrorCode::DataError;
                auto decoder = core::CodecRegistry::instance().createDecoder(coder.MethodID);
                if (!decoder)
                    return ErrorCode::Unsupported;
                Z7_TRY(decoder->setDecoderProperties(properties + coder.PropsOffset, coder.PropsSize));
                Z7_TRY(configureDecoder(*decoder));
                std::unique_ptr<io::MemoryReader> readers[4];
                codec::ICoder::code2_streams streams{};
                std::optional<UInt64> inputSizes[4], outputSizes[]{expected};
                for (unsigned i = 0; i < 4; ++i) {
                    readers[i] = std::make_unique<io::MemoryReader>(*inputs[i]);
                    streams.inStreams[i] = readers[i].get();
                    inputSizes[i] = inputs[i]->size();
                }
                io::MemoryWriter output(static_cast<size_t>(expected));
                streams.numInStreams = 4;
                streams.numOutStreams = 1;
                streams.outStreams[0] = &output;
                Z7_TRY(decoder->code2(streams, inputSizes, outputSizes, callback ? &progress : nullptr));
                result = output.takeBuffer();
            } else {
                if (inputs.size() != 1)
                    return ErrorCode::Unsupported;
                const auto& input = *inputs[0];
                auto takeInput = [&]() -> std::vector<Byte> {
                    const auto& source = sources[inputStart[index]];
                    const UInt32 refs = source.coder >= 0 ? outputRefs[(UInt32)source.coder]
                                                         : packRefs[(UInt32)source.pack];
                    if (refs == 1)
                        return std::move(*inputs[0]);
                    return input;
                };
                if (coder.MethodID == 0)
                    result = takeInput();
                else if (coder.MethodID == 0x6F10701) {
                    if (_password.empty())
                        return ErrorCode::PasswordRequired;
                    AesProps aes{};
                    if (!parseAesProps(properties + coder.PropsOffset, coder.PropsSize, aes))
                        return ErrorCode::Unsupported;
                    auto password = text::passwordBytes(_password);
                    Byte key[k7zAesKeySize];
                    Z7_TRY(deriveKey(aes, password.data(), password.size(), key, callback ? &progress : nullptr));
                    result = takeInput();
                    Z7_TRY(progress.begin(ExtractPhase::Decrypting, result.size()));
                    Z7_TRY(aesCbcDecrypt(result.data(), result.size(), key, aes, callback ? &progress : nullptr));
                    if (expected > result.size())
                        return ErrorCode::DataError;
                    result.resize((SizeT)expected);
                } else if (coder.MethodID == 3 || coder.MethodID == 0x0A || coder.MethodID == 0x0B ||
                           coder.MethodID == 0x3030103 || coder.MethodID == 0x3030205 || coder.MethodID == 0x3030401 ||
                           coder.MethodID == 0x3030501 || coder.MethodID == 0x3030701 || coder.MethodID == 0x3030805) {
                    result = takeInput();
                    Z7_TRY(applyBranchFilter(coder.MethodID, properties + coder.PropsOffset, coder.PropsSize, result));
                } else {
                    auto decoder = core::CodecRegistry::instance().createDecoder(coder.MethodID);
                    if (!decoder)
                        return ErrorCode::Unsupported;
                    Z7_TRY(decoder->setDecoderProperties(properties + coder.PropsOffset, coder.PropsSize));
                    Z7_TRY(configureDecoder(*decoder));
                    io::MemoryReader reader(input);
                    io::MemoryWriter output(static_cast<size_t>(expected));
                    Z7_TRY(decoder->code(reader, output, input.size(), expected, callback ? &progress : nullptr));
                    result = output.takeBuffer();
                }
            }
            if (result.size() != expected)
                return ErrorCode::DataError;
            for (UInt32 stream = inputStart[index]; stream < inputStart[index + 1]; ++stream) {
                const auto& source = sources[stream];
                auto& refs = source.coder >= 0 ? outputRefs[(UInt32)source.coder] : packRefs[(UInt32)source.pack];
                if (--refs == 0)
                    std::vector<Byte>().swap(*inputs[stream - inputStart[index]]);
            }
            Z7_TRY(progress.report(expected));
            state[index] = 2;
            return {};
        };
        auto decodedResult = evaluate(folder.UnpackStream);
        if (!decodedResult) {
            const auto error = decodedResult.error();
            if (encrypted &&
                (error == ErrorCode::DataError || error == ErrorCode::CRCError || error == ErrorCode::UnexpectedEnd))
                return ErrorCode::WrongPassword;
            return error;
        }
        for (Byte visited : state)
            if (visited != 2)
                return ErrorCode::DataError;
        auto& decoded = outputs[folder.UnpackStream];
        if (SzBitWithVals_Check(&db.FolderCRCs, folderIndex) &&
            CrcCalc(decoded.data(), decoded.size()) != db.FolderCRCs.Vals[folderIndex])
            return encrypted ? ErrorCode::WrongPassword : ErrorCode::CRCError;
        return std::move(decoded);
    } catch (const std::bad_alloc&) {
        return ErrorCode::OutOfMemory;
    }

    // Write the portion of decoded folder data belonging to a specific file
    auto writeFilePortion(UInt32 folderIndex, UInt32 fileIndex, const std::vector<Byte>& decoded,
                          io::SequentialWriter* outStream, Int32 testMode) -> VoidResult {
        (void)testMode;
        UInt64 folderBase = _db.UnpackPositions[_db.FolderToFile[folderIndex]];
        UInt64 fileStart = _db.UnpackPositions[fileIndex] - folderBase;
        UInt64 fileSize = _db.UnpackPositions[fileIndex + 1] - _db.UnpackPositions[fileIndex];
        if (fileStart > decoded.size() || fileSize > decoded.size() - fileStart)
            return ErrorCode::DataError;
        if (fileSize && SzBitWithVals_Check(&_db.CRCs, fileIndex) &&
            CrcCalc(decoded.data() + (SizeT)fileStart, (SizeT)fileSize) != _db.CRCs.Vals[fileIndex])
            return _files[fileIndex].encrypted ? ErrorCode::WrongPassword : ErrorCode::CRCError;
        if (outStream && fileSize) {
            Z7_TRY(outStream->writeExact(decoded.data() + (SizeT)fileStart, (SizeT)fileSize));
        }
        return {};
    }

    // Apply a single branch filter to the data in-place
    static auto applyBranchFilter(UInt32 methodId, const Byte* props, unsigned propsSize, std::vector<Byte>& data)
        -> VoidResult {
        if (data.empty())
            return {};
        SizeT size = data.size();
        Byte* buf = data.data();

        switch (methodId) {
        case 0x03: { // Delta
            if (propsSize != 1)
                return ErrorCode::DataError;
            Byte state[DELTA_STATE_SIZE];
            Delta_Init(state);
            Delta_Decode(state, (unsigned)props[0] + 1, buf, size);
            return {};
        }
        case 0x3030103: { // BCJ x86
            UInt32 pc = 0;
            UInt32 state = Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL;
            if (propsSize == 4) {
                pc = GetUi32(props);
                if (pc & 3)
                    return ErrorCode::DataError;
            } else if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_ST_DEC(X86)(buf, size, pc, &state);
            return {};
        }
        case 0x3030501: // ARM
            if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_DEC(ARM)(buf, size, 0);
            return {};
        case 0x3030701: // ARMT
            if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_DEC(ARMT)(buf, size, 0);
            return {};
        case 0x3030205: // PPC
            if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_DEC_2(BranchConv_PPC)(buf, size, 0);
            return {};
        case 0x3030805: // SPARC
            if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_DEC(SPARC)(buf, size, 0);
            return {};
        case 0x3030401: // IA64
            if (propsSize != 0)
                return ErrorCode::DataError;
            Z7_BRANCH_CONV_DEC(IA64)(buf, size, 0);
            return {};
        case 0x0A: { // ARM64
            UInt32 pc = 0;
            if (propsSize == 4) {
                pc = GetUi32(props);
                if (pc & 3)
                    return ErrorCode::DataError;
            } else if (propsSize != 0)
                return ErrorCode::DataError;
            z7_BranchConv_ARM64_Dec(buf, size, pc);
            return {};
        }
        case 0x0B: { // RISCV
            UInt32 pc = 0;
            if (propsSize == 4) {
                pc = GetUi32(props);
                if (pc & 1)
                    return ErrorCode::DataError;
            } else if (propsSize != 0)
                return ErrorCode::DataError;
            z7_BranchConv_RISCV_Dec(buf, size, pc);
            return {};
        }
        default:
            return ErrorCode::Unsupported;
        }
    }

    static auto aesCbcDecrypt(Byte* data, SizeT size, const Byte* key, const AesProps& props,
                              codec::IProgress* progress) -> VoidResult {
        if (size % AES_BLOCK_SIZE)
            return ErrorCode::DataError;
        // Buffer: AES_NUM_IVMRK_WORDS + 4 extra words for key schedule
        constexpr unsigned kAesWords = AES_NUM_IVMRK_WORDS + 4;
        std::vector<Byte> aesAligned(kAesWords * sizeof(UInt32) + 16);
        uintptr_t addr = (uintptr_t)aesAligned.data();
        addr = (addr + 15) & ~(uintptr_t)15;
        UInt32* aes = (UInt32*)addr;

        Byte iv[AES_BLOCK_SIZE] = {};
        if (props.ivSize > 0)
            std::memcpy(iv, props.iv, props.ivSize);

        // Use aes+4 offset so AesCbc_Init(iv at aes[0..3]) doesn't overwrite keyMode (at aes[4])
        Aes_SetKey_Dec(aes + 4, key, k7zAesKeySize);
        AesCbc_Init(aes, iv);

        for (SizeT done = 0; done < size;) {
            const SizeT chunk = std::min(size - done, SizeT{1 << 20});
            g_AesCbc_Decode(aes, data + done, chunk / AES_BLOCK_SIZE);
            done += chunk;
            const UInt64 completed = done;
            if (progress && !progress->onProgress(nullptr, &completed))
                return ErrorCode::ProgressAbort;
        }

        return {};
    }
};

static struct Z7zReg {
    Z7zReg() {
        RegisterReadOnlyHandler("7z", {"7z"}, {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, 0, 0,
                                [] { return std::make_unique<Z7zReader>(); });
    }
} g_z7zReg;

} // anonymous namespace
} // namespace lib7z::archive

// Anchor for static library linking (forces Z7zHandler.obj to be pulled in)
void __z7z_handler_anchor() {}
