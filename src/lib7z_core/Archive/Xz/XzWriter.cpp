// XzWriter.cpp — XZ archive writer using C/XzEnc.h
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/Stream.h"

#include "../HandlerUtil.h"
#include "7zCrc.h"
#include "Alloc.h"
#include "XzCrc64.h"
#include "XzEnc.h"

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

        CrcGenerateTable();
        Crc64GenerateTable();

        CXzProps props;
        XzProps_Init(&props);
        props.lzma2Props.lzmaProps.level = _level;
        props.lzma2Props.lzmaProps.dictSize = 1 << 23;
        props.lzma2Props.numTotalThreads = 1;
        props.blockSize = XZ_PROPS_BLOCK_SIZE_SOLID;
        props.checkId = XZ_CHECK_CRC64;
        Lzma2EncProps_Normalize(&props.lzma2Props);

        CSeqInStreamAdapter inAdapter;
        CSeqOutStreamAdapter outAdapter;
        InitSeqInStream(&inAdapter, inStream.get());
        InitSeqOutStream(&outAdapter, outStream.get());

        CProgressAdapter progress{{CProgressAdapter::report}, callback};
        SRes sres = Xz_Encode(&outAdapter.vt, &inAdapter.vt, &props, &progress.vt);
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
