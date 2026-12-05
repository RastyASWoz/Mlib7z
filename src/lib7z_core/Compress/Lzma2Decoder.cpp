// Lzma2Decoder.cpp — LZMA2 decoder wrapping C/Lzma2DecMt.h
// Replaces: CPP/7zip/Compress/Lzma2Decoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "Lzma2DecMt.h"

#include <algorithm>
#include <limits>

namespace {

using namespace lib7z;

// C ISeqInStream adapter wrapping C++ SequentialReader
struct CSeqInStreamAdapter {
    ISeqInStream vt;
    io::SequentialReader* reader;
};

static SRes CSeqInStream_Read(ISeqInStreamPtr p, void* data, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqInStreamAdapter, vt);
    auto result = self->reader->read(static_cast<Byte*>(data), *size);
    if (!result) {
        *size = 0;
        return SZ_ERROR_READ;
    }
    *size = result.value();
    return SZ_OK;
}

static void InitCSeqInStream(CSeqInStreamAdapter* a, io::SequentialReader* r) {
    a->vt.Read = CSeqInStream_Read;
    a->reader = r;
}

// C ISeqOutStream adapter wrapping C++ SequentialWriter
struct CSeqOutStreamAdapter {
    ISeqOutStream vt;
    io::SequentialWriter* writer;
};

static size_t CSeqOutStream_Write(ISeqOutStreamPtr p, const void* data, size_t size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqOutStreamAdapter, vt);
    auto result = self->writer->write(static_cast<const Byte*>(data), size);
    if (!result)
        return 0;
    return result.value();
}

static void InitCSeqOutStream(CSeqOutStreamAdapter* a, io::SequentialWriter* w) {
    a->vt.Write = CSeqOutStream_Write;
    a->writer = w;
}

// C ICompressProgress adapter
struct CProgressAdapter {
    ICompressProgress vt;
    codec::IProgress* progress;
};

static SRes CProgress_OnProgress(ICompressProgressPtr p, UInt64 inSize, UInt64 outSize) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CProgressAdapter, vt);
    if (self->progress && !self->progress->onProgress(&inSize, &outSize))
        return SZ_ERROR_PROGRESS;
    return SZ_OK;
}

static void InitCProgress(CProgressAdapter* a, codec::IProgress* progress) {
    a->vt.Progress = CProgress_OnProgress;
    a->progress = progress;
}

} // anonymous namespace

namespace lib7z::codec {

class Lzma2Decoder : public ICoder {
    CLzma2DecMtHandle _dec;
    Byte _prop;
    bool _propsSet;
    bool _finishMode;
    UInt32 _inBufSize;
    UInt32 _outStep;
    UInt32 _numThreads;
    UInt64 _memLimit;
    bool _tryMt;

  public:
    Lzma2Decoder()
        : _dec(nullptr),
          _prop(0xFF),
          _propsSet(false),
          _finishMode(false),
          _inBufSize(1 << 20),
          _outStep(1 << 20),
          _numThreads(1),
          _memLimit(UInt64(sizeof(size_t)) << 28),
          _tryMt(true) {}

    ~Lzma2Decoder() override {
        if (_dec)
            Lzma2DecMt_Destroy(_dec);
    }

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (size != 1)
            return ErrorCode::InvalidArg;
        if (data[0] > 40)
            return ErrorCode::InvalidArg;
        _prop = data[0];
        _propsSet = true;
        return {};
    }

    auto setFinishMode(UInt32 finishMode) -> VoidResult override {
        _finishMode = (finishMode != 0);
        return {};
    }

    auto setInBufSize(UInt32 size) -> VoidResult override {
        _inBufSize = size;
        return {};
    }

    auto setOutBufSize(UInt32 size) -> VoidResult override {
        _outStep = size;
        return {};
    }

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _numThreads = numThreads;
        return {};
    }

    auto setMemLimit(UInt64 memLimit) -> VoidResult override {
        _memLimit = memLimit;
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64> outSize, IProgress* progress) -> VoidResult override {
        if (!_propsSet)
            return ErrorCode::InvalidArg;

        if (!_dec) {
            _dec = Lzma2DecMt_Create(&g_Alloc, &g_BigAlloc);
            if (!_dec)
                return ErrorCode::OutOfMemory;
        }

        CLzma2DecMtProps props;
        Lzma2DecMtProps_Init(&props);
        props.inBufSize_ST = _inBufSize;
        props.outStep_ST = _outStep;

#ifndef Z7_ST
        if (_tryMt && _numThreads > 1) {
            // LZMA2's property byte specifies the history dictionary, not a block size.
            const UInt64 dictionary = _prop == 40 ? UInt64{0xFFFFFFFF}
                : (UInt64{2} + _prop % 2) * (UInt64{1} << (11 + _prop / 2));
            // Keep the C backend's block capacity; large dictionaries need at least
            // their history size. Reserve a full second block for packed input.
            const UInt64 outputCapacity = std::max(dictionary, UInt64{props.outBlockMax});
            const UInt64 inputCapacity = outputCapacity + props.inBufSize_MT;
            if (inputCapacity <= std::numeric_limits<size_t>::max()) {
                props.outBlockMax = static_cast<size_t>(outputCapacity);
                props.inBlockMax = static_cast<size_t>(inputCapacity);
                // Include input links, probability tables and thread stack headroom.
                const UInt64 workerBudget = outputCapacity + inputCapacity + (UInt64{2} << 20);
                const UInt64 workers = std::clamp<UInt64>(_memLimit / workerBudget, 1, _numThreads);
                props.numThreads = static_cast<unsigned>(workers);
            }
        }
#endif

        CSeqInStreamAdapter inAdapter;
        CSeqOutStreamAdapter outAdapter;
        CProgressAdapter progAdapter;

        InitCSeqInStream(&inAdapter, &inStream);
        InitCSeqOutStream(&outAdapter, &outStream);
        InitCProgress(&progAdapter, progress);

        UInt64 inProcessed = 0;
        int isMT = False;
#ifndef Z7_ST
        isMT = _tryMt;
#endif

        SRes res = Lzma2DecMt_Decode(_dec, _prop, &props, &outAdapter.vt,
                                     outSize.has_value() ? &outSize.value() : nullptr, _finishMode ? 1 : 0,
                                     &inAdapter.vt, &inProcessed, &isMT, progress ? &progAdapter.vt : nullptr);

#ifndef Z7_ST
        if (props.numThreads > 1)
            _tryMt = (isMT != False);
#endif

        if (res == SZ_OK && _finishMode) {
            if (inSize.has_value() && inSize.value() != inProcessed)
                res = SZ_ERROR_DATA;
        }

        if (res != SZ_OK)
            return fromSRes(res);
        return {};
    }
};

// Registration
static struct Lzma2DecoderReg {
    Lzma2DecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x21, "LZMA2", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<Lzma2Decoder>(); }, nullptr);
    }
} g_lzma2DecoderReg;

} // namespace lib7z::codec
