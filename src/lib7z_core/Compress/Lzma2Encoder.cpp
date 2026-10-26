// Lzma2Encoder.cpp — LZMA2 encoder wrapping C/Lzma2Enc.h
// Replaces: CPP/7zip/Compress/Lzma2Encoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "Lzma2Enc.h"

namespace {

using namespace lib7z;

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

class Lzma2Encoder : public ICoder {
    CLzma2EncHandle _enc;
    CLzma2EncProps _props;
    bool _propsSet;
    UInt64 _expectedDataSize;

  public:
    Lzma2Encoder() : _enc(nullptr), _propsSet(false), _expectedDataSize((UInt64)(Int64)-1) {
        Lzma2EncProps_Init(&_props);
    }

    ~Lzma2Encoder() override {
        if (_enc)
            Lzma2Enc_Destroy(_enc);
    }

    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; i++) {
            switch (props[i].id) {
            case CoderPropID::Level:
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _props.lzmaProps.level = *v;
                break;
            case CoderPropID::DictionarySize:
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _props.lzmaProps.dictSize = *v;
                break;
            case CoderPropID::NumThreads:
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _props.numTotalThreads = (int)*v;
                break;
            default:
                break;
            }
        }
        Lzma2EncProps_Normalize(&_props);
        _propsSet = true;
        return {};
    }

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _props.numTotalThreads = (int)numThreads;
        Lzma2EncProps_Normalize(&_props);
        _propsSet = true;
        return {};
    }

    auto writeCoderProperties(io::SequentialWriter& outStream) -> VoidResult override {
        if (!_enc) {
            _enc = Lzma2Enc_Create(&g_Alloc, &g_BigAlloc);
            if (!_enc)
                return ErrorCode::OutOfMemory;
            SRes res = Lzma2Enc_SetProps(_enc, &_props);
            if (res != SZ_OK)
                return ErrorCode::InvalidArg;
        }
        Byte prop = Lzma2Enc_WriteProperties(_enc);
        return outStream.writeExact(&prop, 1);
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        if (!_enc) {
            _enc = Lzma2Enc_Create(&g_Alloc, &g_BigAlloc);
            if (!_enc)
                return ErrorCode::OutOfMemory;
            SRes res = Lzma2Enc_SetProps(_enc, &_props);
            if (res != SZ_OK)
                return ErrorCode::InvalidArg;
        }
        if (inSize.has_value() && inSize.value() != (UInt64)(Int64)-1)
            Lzma2Enc_SetDataSize(_enc, inSize.value());

        CSeqInStreamAdapter inAdapter;
        CSeqOutStreamAdapter outAdapter;
        CProgressAdapter progAdapter;

        InitCSeqInStream(&inAdapter, &inStream);
        InitCSeqOutStream(&outAdapter, &outStream);
        InitCProgress(&progAdapter, progress);

        SRes res = Lzma2Enc_Encode2(_enc, &outAdapter.vt, nullptr, nullptr, &inAdapter.vt, nullptr, 0,
                                    progress ? &progAdapter.vt : nullptr);

        if (res != SZ_OK)
            return ErrorCode::DataError;
        return {};
    }
};

// Registration
static struct Lzma2EncoderReg {
    Lzma2EncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x21, "LZMA2", 1, 1, false, true, false}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<Lzma2Encoder>(); });
    }
} g_lzma2EncoderReg;

} // namespace lib7z::codec
