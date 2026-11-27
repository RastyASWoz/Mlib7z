// XzWriter.cpp — XZ archive writer using C/XzEnc.h
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/Stream.h"

#include "../HandlerUtil.h"
#include "../CryptoInit.h"
#include "7zCrc.h"
#include "Alloc.h"
#include "XzCrc64.h"
#include "XzEnc.h"

#include <algorithm>
#include <thread>

namespace {

struct CSeqOutStreamAdapter {
    ISeqOutStream vt;
    lib7z::io::SequentialWriter* writer;
    UInt64 processed = 0;
};

static size_t CSeqOutStream_Write(ISeqOutStreamPtr p, const void* data, size_t size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqOutStreamAdapter, vt);
    if (!self->writer->writeExact(static_cast<const lib7z::Byte*>(data), size))
        return 0;
    self->processed += size;
    return size;
}

static void InitSeqOutStream(CSeqOutStreamAdapter* a, lib7z::io::SequentialWriter* w) {
    a->vt.Write = CSeqOutStream_Write;
    a->writer = w;
}

struct CSeqInStreamAdapter {
    ISeqInStream vt;
    lib7z::io::SequentialReader* reader;
    UInt64 processed = 0;
};

static SRes CSeqInStream_Read(ISeqInStreamPtr p, void* data, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqInStreamAdapter, vt);
    auto result = self->reader->read(static_cast<lib7z::Byte*>(data), *size);
    if (!result) {
        *size = 0;
        return SZ_ERROR_READ;
    }
    *size = result.value();
    self->processed += *size;
    return SZ_OK;
}

static void InitSeqInStream(CSeqInStreamAdapter* a, lib7z::io::SequentialReader* r) {
    a->vt.Read = CSeqInStream_Read;
    a->reader = r;
}

struct CProgressAdapter {
    ICompressProgress vt;
    lib7z::codec::IProgress* progress;

    static SRes report(ICompressProgressPtr p, UInt64 input, UInt64 output) {
        auto* self = Z7_CONTAINER_FROM_VTBL(p, CProgressAdapter, vt);
        return self->progress->onProgress(&input, &output) ? SZ_OK : SZ_ERROR_PROGRESS;
    }
};

} // anonymous namespace

namespace lib7z::archive {
namespace {

class XzWriter : public ArchiveWriter {
    std::string _password;
    int _level = 5;
    UInt32 _threads = 0;
    UInt32 _dictionary = 0;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult override {
        for (UInt32 i = 0; i < numProps; ++i) {
            if (names && names[i] == "password") {
                if (auto s = std::get_if<std::string>(&values[i])) {
                    _password = *s;
                    continue;
                }
            }
            if (names && names[i] == "mx") {
                if (auto v = std::get_if<UInt32>(&values[i])) {
                    _level = *v > 9 ? 9 : (int)*v;
                    continue;
                }
            }
            if (names && (names[i] == "md" || names[i] == "d")) {
                if (auto v = std::get_if<UInt32>(&values[i])) {
                    if (!*v) return ErrorCode::InvalidArg;
                    _dictionary = *v;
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

    auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!outStream || numItems != 1 || !callback)
            return ErrorCode::InvalidArg;
        if (!_password.empty())
            return ErrorCode::NotImplemented;

        Int32 newData = 1, newProps = 1;
        UInt32 index = 0;
        Z7_TRY(callback->getUpdateItemInfo(0, &newData, &newProps, &index));
        std::unique_ptr<io::SequentialReader> inStream;
        Z7_TRY(callback->getStream(0, &inStream));
        if (!inStream)
            return ErrorCode::InvalidArg;

        static const bool crcReady = [] {
            CrcGenerateTable();
            Crc64GenerateTable();
            return true;
        }();
        (void)crcReady;
        prepareArchiveCrypto();

        UInt64 knownSize = 0;
        const bool hasKnownSize = callback->getArchiveSize(0, &knownSize).has_value();

        const UInt32 threads = _threads > 0 ? _threads : std::max(1u, std::thread::hardware_concurrency());

        CXzProps props;
        XzProps_Init(&props);
        props.lzma2Props.lzmaProps.level = _level;
        props.lzma2Props.lzmaProps.dictSize = _dictionary;
        props.numTotalThreads = static_cast<int>(threads);
        props.blockSize = threads > 1 ? XZ_PROPS_BLOCK_SIZE_AUTO : XZ_PROPS_BLOCK_SIZE_SOLID;
        props.checkId = XZ_CHECK_CRC32;
        if (threads > 1 && hasKnownSize && knownSize > 0) {
            constexpr UInt64 kMaxAutoBlockMem = UInt64{1} << 30; // Cap concurrent XZ encoders near ~1 GiB
            CLzmaEncProps normalized = props.lzma2Props.lzmaProps;
            LzmaEncProps_Normalize(&normalized);
            const UInt32 encThreads = static_cast<UInt32>(std::max(1, normalized.numThreads));
            UInt32 blockThreads = std::clamp(threads / encThreads, 1u, 8u);
            const UInt64 minBlock = std::max<UInt64>(4ull << 20, normalized.dictSize / 2);
            const UInt64 maxBlock = std::max(minBlock, UInt64(normalized.dictSize) * 4);
            auto computeBlock = [&](UInt32 count) {
                const UInt64 share = knownSize / count + (knownSize % count != 0);
                return std::clamp((share + (1u << 20) - 1) & ~UInt64((1u << 20) - 1), minBlock, maxBlock);
            };
            UInt64 desired = computeBlock(blockThreads);
            while (blockThreads > 1) {
                const UInt64 effectiveDict = std::min<UInt64>(normalized.dictSize, desired);
                const UInt64 perBlockMem = effectiveDict * 12 + desired * 2;
                if (perBlockMem * blockThreads <= kMaxAutoBlockMem)
                    break;
                --blockThreads;
                desired = computeBlock(blockThreads);
            }
            props.blockSize = knownSize > desired && blockThreads > 1 ? desired : XZ_PROPS_BLOCK_SIZE_SOLID;
            if (props.blockSize != XZ_PROPS_BLOCK_SIZE_SOLID) {
                props.lzma2Props.blockSize = LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
                props.lzma2Props.numTotalThreads = static_cast<int>(encThreads);
                props.numBlockThreads_Max = static_cast<int>(blockThreads);
            }
        }
        if (hasKnownSize)
            props.reduceSize = knownSize;

        CSeqInStreamAdapter inAdapter;
        CSeqOutStreamAdapter outAdapter;
        InitSeqInStream(&inAdapter, inStream.get());
        InitSeqOutStream(&outAdapter, outStream.get());

        CProgressAdapter progress{{CProgressAdapter::report}, callback};
        CXzEncHandle enc = XzEnc_Create(&g_Alloc, &g_BigAlloc);
        if (!enc)
            return ErrorCode::OutOfMemory;
        SRes sres = XzEnc_SetProps(enc, &props);
        if (sres == SZ_OK && hasKnownSize)
            XzEnc_SetDataSize(enc, knownSize);
        if (sres == SZ_OK)
            sres = XzEnc_Encode(enc, &outAdapter.vt, &inAdapter.vt, &progress.vt);
        XzEnc_Destroy(enc);
        if (sres != SZ_OK)
            return fromSRes(sres);
        if (!callback->onProgress(&inAdapter.processed, &outAdapter.processed))
            return ErrorCode::ProgressAbort;

        return callback->setOperationResult(0);
    }
};

static struct XzWriterReg {
    XzWriterReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"XZ", {"xz", "txz"}, "xz", {0xFD, '7', 'z', 'X', 'Z', 0}, 0, true, 0, "XZ archive"},
            nullptr, []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<XzWriter>(); }, nullptr});
    }
} g_xzWriterReg;

} // anonymous namespace
} // namespace lib7z::archive

void __xz_writer_anchor() {}
