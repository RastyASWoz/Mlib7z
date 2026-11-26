// LzmaEncoder.cpp — LZMA encoder wrapping C/LzmaEnc.c
// Replaces: CPP/7zip/Compress/LzmaEncoder.cpp (COM-based CEncoder)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "LzmaEnc.h"

namespace {

// Adapters: same pattern as LzmaDecoder.cpp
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

// Progress adapter: C++ IProgress → C ICompressProgress
struct CProgressAdapter {
    ICompressProgress vt;
    lib7z::codec::IProgress* progress;
};

static SRes CProgress_Progress(ICompressProgressPtr p, UInt64 inSize, UInt64 outSize) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CProgressAdapter, vt);
    if (self->progress->onProgress(&inSize, &outSize))
        return SZ_OK;
    return SZ_ERROR_PROGRESS;
}

static void InitProgress(CProgressAdapter* a, lib7z::codec::IProgress* prog) {
    a->vt.Progress = CProgress_Progress;
    a->progress = prog;
}

} // anonymous namespace

namespace lib7z::codec {

class LzmaEncoder : public ICoder {
    CLzmaEncHandle _enc;
    CLzmaEncProps _props;

  public:
    LzmaEncoder() : _enc(nullptr) {
        LzmaEncProps_Init(&_props);
        _enc = LzmaEnc_Create(&g_AlignedAlloc);
        if (!_enc)
            throw std::bad_alloc();
    }

    ~LzmaEncoder() override {
        if (_enc)
            LzmaEnc_Destroy(_enc, &g_AlignedAlloc, &g_BigAlloc);
    }

    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; i++) {
            const auto& p = props[i];
            switch (p.id) {
            case CoderPropID::Level:
                _props.level = static_cast<int>(std::get<UInt32>(p.value));
                break;
            case CoderPropID::DictionarySize:
                _props.dictSize = std::get<UInt32>(p.value);
                break;
            case CoderPropID::NumFastBytes:
                _props.fb = static_cast<int>(std::get<UInt32>(p.value));
                break;
            case CoderPropID::NumThreads:
                _props.numThreads = static_cast<int>(std::get<UInt32>(p.value));
                break;
            case CoderPropID::Algorithm:
                _props.algo = static_cast<int>(std::get<UInt32>(p.value));
                break;
            case CoderPropID::MatchFinder: {
                auto& s = std::get<std::string>(p.value);
                // Map match finder string to btMode/numHashBytes (simplified for pilot)
                if (s == "HC4") {
                    _props.btMode = 1;
                    _props.numHashBytes = 4;
                } else if (s == "BT4") {
                    _props.btMode = 1;
                    _props.numHashBytes = 4;
                } else if (s == "BT5") {
                    _props.btMode = 1;
                    _props.numHashBytes = 5;
                }
                // default: keep existing
                break;
            }
            case CoderPropID::EndMarker:
                _props.writeEndMark = std::get<bool>(p.value) ? 1 : 0;
                break;
            case CoderPropID::ReduceSize:
                _props.reduceSize = std::get<UInt64>(p.value);
                break;
            default:
                break;
            }
        }
        LzmaEncProps_Normalize(&_props);
        SRes res = LzmaEnc_SetProps(_enc, &_props);
        if (res != SZ_OK)
            return fromSRes(res);
        return {};
    }

    auto writeCoderProperties(io::SequentialWriter& outStream) -> VoidResult override {
        Byte propsData[LZMA_PROPS_SIZE];
        SizeT propsSize = LZMA_PROPS_SIZE;
        SRes res = LzmaEnc_WriteProperties(_enc, propsData, &propsSize);
        if (res != SZ_OK)
            return fromSRes(res);
        Z7_TRY(outStream.writeExact(propsData, propsSize));
        return {};
    }

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _props.numThreads = static_cast<int>(numThreads);
        LzmaEncProps_Normalize(&_props);
        SRes res = LzmaEnc_SetProps(_enc, &_props);
        if (res != SZ_OK)
            return fromSRes(res);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64> /*outSize*/, IProgress* progress) -> VoidResult override {
        CSeqInStreamAdapter inAdapter;
        InitSeqInStream(&inAdapter, &inStream);

        CSeqOutStreamAdapter outAdapter;
        InitSeqOutStream(&outAdapter, &outStream);

        CProgressAdapter progAdapter;
        ICompressProgress* cProgress = nullptr;
        if (progress) {
            InitProgress(&progAdapter, progress);
            cProgress = &progAdapter.vt;
        }

        if (inSize)
            LzmaEnc_SetDataSize(_enc, *inSize);
        SRes res = LzmaEnc_Encode(_enc, &outAdapter.vt, &inAdapter.vt, cProgress, &g_AlignedAlloc, &g_BigAlloc);
        if (res != SZ_OK)
            return fromSRes(res);
        return {};
    }
};

// Registration
struct LzmaEncoderReg {
    LzmaEncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30101, "LZMA", 1, 1, false, true, false},
            nullptr, // decoder registered separately
            []() -> std::unique_ptr<ICoder> { return std::make_unique<LzmaEncoder>(); });
    }
};
static LzmaEncoderReg g_lzmaEncoderReg;

} // namespace lib7z::codec

void __lzma_encoder_reg_anchor() {}
