// XzDecoder.cpp — XZ / TXZ decoder wrapping C/Xz.h (XzDecMt)
// Replaces: CPP/7zip/Compress/XzDecoder.cpp
// Method ID: 0x30501 (XZ)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"
#include "Alloc.h"
#include "Sha256.h"
#include "Xz.h"
#include "XzCrc64.h"

#include <algorithm>

namespace lib7z::codec {
namespace {

struct XzSeqInAdapter {
    ISeqInStream vt;
    io::SequentialReader* reader;
    std::optional<UInt64> limit;
    UInt64 consumed = 0;
    ErrorCode error = ErrorCode::Ok;

    static SRes read(ISeqInStreamPtr p, void* data, size_t* size) {
        auto* self = Z7_CONTAINER_FROM_VTBL(p, XzSeqInAdapter, vt);
        SizeT req = *size;
        if (self->limit) {
            if (self->consumed >= *self->limit) {
                *size = 0;
                return SZ_OK;
            }
            req = static_cast<SizeT>(std::min<UInt64>(req, *self->limit - self->consumed));
        }
        if (req == 0) {
            *size = 0;
            return SZ_OK;
        }
        auto r = self->reader->read(static_cast<Byte*>(data), req);
        if (!r) {
            *size = 0;
            self->error = r.error();
            return SZ_ERROR_READ;
        }
        *size = r.value();
        self->consumed += r.value();
        return SZ_OK;
    }
};

struct XzSeqOutAdapter {
    ISeqOutStream vt;
    io::SequentialWriter* writer;
    ErrorCode error = ErrorCode::Ok;

    static size_t write(ISeqOutStreamPtr p, const void* data, size_t size) {
        auto* self = Z7_CONTAINER_FROM_VTBL(p, XzSeqOutAdapter, vt);
        auto r = self->writer->writeExact(static_cast<const Byte*>(data), size);
        if (!r) {
            self->error = r.error();
            return 0;
        }
        return size;
    }
};

struct XzProgressAdapter {
    ICompressProgress vt;
    IProgress* progress;

    static SRes report(ICompressProgressPtr p, UInt64 inSize, UInt64 outSize) {
        auto* self = Z7_CONTAINER_FROM_VTBL(p, XzProgressAdapter, vt);
        if (self->progress && !self->progress->onProgress(&inSize, &outSize))
            return SZ_ERROR_PROGRESS;
        return SZ_OK;
    }
};

} // namespace

class XzDecoder : public ICoder {
    CXzDecMtHandle _dec = nullptr;
    bool _finishStream = false;
    UInt32 _numThreads = 1;
    UInt64 _memLimit = sizeof(size_t) == 8 ? (UInt64{4} << 30) : (UInt64{256} << 20);

  public:
    XzDecoder() = default;
    ~XzDecoder() override {
        if (_dec)
            XzDecMt_Destroy(_dec);
    }

    auto setFinishMode(UInt32 fm) -> VoidResult override {
        _finishStream = (fm != 0);
        return {};
    }

    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _numThreads = numThreads > 0 ? numThreads : 1;
        return {};
    }

    auto setMemLimit(UInt64 memLimit) -> VoidResult override {
        _memLimit = memLimit;
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64> outSize, IProgress* progress) -> VoidResult override {
        static const bool tablesReady = [] {
            CrcGenerateTable();
            Crc64GenerateTable();
            Sha256Prepare();
            return true;
        }();
        (void)tablesReady;

        if (!_dec) {
            _dec = XzDecMt_Create(&g_Alloc, &g_BigAlloc);
            if (!_dec)
                return ErrorCode::OutOfMemory;
        }

        CXzDecMtProps props;
        XzDecMtProps_Init(&props);
#ifndef Z7_ST
        props.numThreads = _numThreads;
        props.memUseMax = static_cast<size_t>(std::min<UInt64>(_memLimit, static_cast<UInt64>(SIZE_MAX)));
#endif

        XzSeqInAdapter inAdapter{{XzSeqInAdapter::read}, &inStream, inSize};
        XzSeqOutAdapter outAdapter{{XzSeqOutAdapter::write}, &outStream};
        XzProgressAdapter progAdapter{{XzProgressAdapter::report}, progress};

        if (progress) {
            const UInt64 zero = 0;
            if (!progress->onProgress(&zero, &zero))
                return ErrorCode::ProgressAbort;
        }

        CXzStatInfo stat;
        int isMT = False;
        const SRes res = XzDecMt_Decode(_dec, &props, outSize ? &*outSize : nullptr, 1, &outAdapter.vt, &inAdapter.vt,
                                        &stat, &isMT, progress ? &progAdapter.vt : nullptr);

        if (res != SZ_OK) {
            if (res == SZ_ERROR_PROGRESS)
                return ErrorCode::ProgressAbort;
            if (res == SZ_ERROR_WRITE && outAdapter.error != ErrorCode::Ok)
                return outAdapter.error;
            if (res == SZ_ERROR_READ && inAdapter.error != ErrorCode::Ok)
                return inAdapter.error;
            if (res == SZ_ERROR_INPUT_EOF)
                return ErrorCode::UnexpectedEnd;
            return ErrorCode::DataError;
        }
        if (stat.DataAfterEnd)
            return ErrorCode::DataError;
        return {};
    }
};

static struct XzDecoderReg {
    XzDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30501, "XZ", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<XzDecoder>(); }, nullptr);
    }
} g_xzDecoderReg;

} // namespace lib7z::codec
