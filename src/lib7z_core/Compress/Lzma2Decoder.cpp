// Lzma2Decoder.cpp — LZMA2 decoder wrapping C/Lzma2DecMt.h
// Replaces: CPP/7zip/Compress/Lzma2Decoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "Lzma2DecMt.h"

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
            _dec = Lzma2DecMt_Create(&g_Alloc, &g_MidAlloc);
            if (!_dec)
                return ErrorCode::OutOfMemory;
        }

        CLzma2DecMtProps props;
        Lzma2DecMtProps_Init(&props);
        props.inBufSize_ST = _inBufSize;
        props.outStep_ST = _outStep;

#ifndef Z7_ST
        {
            props.numThreads = 1;
            UInt32 numThreads = _numThreads;
            if (_tryMt && numThreads >= 1) {
                UInt32 dictSize = (_prop == 40) ? 0xFFFFFFFF : ((UInt32(2) | (_prop & 1)) << (_prop / 2 + 11));
                UInt64 blockSize = (UInt64)dictSize << 2;
                UInt64 kMin = UInt64(1) << 20;
                if (blockSize < kMin)
                    blockSize = kMin;
                UInt64 kMax = UInt64(1) << 28;
                if (blockSize > kMax)
                    blockSize = kMax;
                if (blockSize < dictSize)
                    blockSize = dictSize;
                blockSize = (blockSize + kMin - 1) & ~(kMin - 1);

                size_t expectedBlockSize = (size_t)blockSize;
                if (expectedBlockSize == blockSize) {
                    size_t inBlockMax = expectedBlockSize + expectedBlockSize / 16;
                    props.outBlockMax = expectedBlockSize;
                    props.inBlockMax = inBlockMax;
                    size_t overhead = props.inBufSize_MT + (1 << 16);
                    UInt64 okThreads = _memLimit / (props.outBlockMax + props.inBlockMax + overhead);
                    if (numThreads > okThreads)
                        numThreads = (UInt32)okThreads;
                    if (numThreads == 0)
                        numThreads = 1;
                    props.numThreads = numThreads;
                }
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
            return ErrorCode::DataError;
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
