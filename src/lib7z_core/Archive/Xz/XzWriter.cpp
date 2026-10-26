// XzWriter.cpp — XZ archive writer using C/XzEnc.h
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/Stream.h"

#include "../HandlerUtil.h"
#include "7zCrc.h"
#include "Alloc.h"
#include "XzCrc64.h"
#include "XzEnc.h"

#include <cstring>
#include <vector>

namespace {

struct CSeqOutStreamAdapter {
    ISeqOutStream vt;
    lib7z::io::SequentialWriter* writer;
};

static size_t CSeqOutStream_Write(ISeqOutStreamPtr p, const void* data, size_t size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqOutStreamAdapter, vt);
    auto result = self->writer->write(static_cast<const lib7z::Byte*>(data), size);
    if (!result)
        return 0;
    return result.value();
}

static void InitSeqOutStream(CSeqOutStreamAdapter* a, lib7z::io::SequentialWriter* w) {
    a->vt.Write = CSeqOutStream_Write;
    a->writer = w;
}

struct CSeqInStreamAdapter {
    ISeqInStream vt;
    lib7z::io::SequentialReader* reader;
};

static SRes CSeqInStream_Read(ISeqInStreamPtr p, void* data, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqInStreamAdapter, vt);
    auto result = self->reader->read(static_cast<lib7z::Byte*>(data), *size);
    if (!result) {
        *size = 0;
        return SZ_ERROR_READ;
    }
    *size = result.value();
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
        if (numItems != 1 || !callback)
            return ErrorCode::InvalidArg;
        if (!_password.empty())
            return ErrorCode::NotImplemented;

        std::vector<Byte> data;
        for (UInt32 i = 0; i < numItems; i++) {
            Int32 newData = 1, newProps = 1;
            UInt32 idx = 0;
            Z7_TRY(callback->getUpdateItemInfo(i, &newData, &newProps, &idx));
            std::unique_ptr<io::SequentialReader> inStream;
            Z7_TRY(callback->getStream(i, &inStream));
            if (!inStream)
                continue;
            Byte buf[65536];
            for (;;) {
                auto r = inStream->read(buf, sizeof(buf));
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (n == 0)
                    break;
                data.insert(data.end(), buf, buf + n);
            }
        }

        CrcGenerateTable();
        Crc64GenerateTable();

        CXzProps props;
        XzProps_Init(&props);
        props.lzma2Props.lzmaProps.level = _level;
        props.lzma2Props.lzmaProps.dictSize = 1 << 23;
        props.lzma2Props.numTotalThreads = 1;
        props.blockSize = XZ_PROPS_BLOCK_SIZE_SOLID;
        props.checkId = XZ_CHECK_CRC64;
        props.forceWriteSizesInHeader = 1;
        Lzma2EncProps_Normalize(&props.lzma2Props);

        lib7z::io::MemoryReader mr(data.data(), data.size());
        CSeqInStreamAdapter inAdapter;
        CSeqOutStreamAdapter outAdapter;
        InitSeqInStream(&inAdapter, &mr);
        InitSeqOutStream(&outAdapter, outStream.get());

        CProgressAdapter progress{{CProgressAdapter::report}, callback};
        SRes sres = Xz_Encode(&outAdapter.vt, &inAdapter.vt, &props, &progress.vt);
        if (sres == SZ_ERROR_PROGRESS)
            return ErrorCode::ProgressAbort;
        if (sres != SZ_OK)
            return ErrorCode::DataError;

        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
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
