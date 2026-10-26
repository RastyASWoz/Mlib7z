// LzmaDecoder.cpp — LZMA decoder wrapping C/LzmaDec.c
// Replaces: CPP/7zip/Compress/LzmaDecoder.cpp (COM-based CDecoder)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

// C layer headers (C/ is in the include path from lib7z_algo)
#include "Alloc.h"
#include "LzmaDec.h"

namespace {

// Adapter: wrap C++ SequentialWriter as C ISeqOutStream
struct CSeqOutStreamAdapter {
    ISeqOutStream vt;
    lib7z::io::SequentialWriter* writer;
};

size_t CSeqOutStream_Write(ISeqOutStreamPtr p, const void* data, size_t size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqOutStreamAdapter, vt);
    auto result = self->writer->write(static_cast<const lib7z::Byte*>(data), size);
    if (!result)
        return 0;
    return result.value();
}

void InitSeqOutStream(CSeqOutStreamAdapter* a, lib7z::io::SequentialWriter* w) {
    a->vt.Write = CSeqOutStream_Write;
    a->writer = w;
}

// Adapter: wrap C++ SequentialReader as C ISeqInStream
struct CSeqInStreamAdapter {
    ISeqInStream vt;
    lib7z::io::SequentialReader* reader;
};

SRes CSeqInStream_Read(ISeqInStreamPtr p, void* data, size_t* size) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, CSeqInStreamAdapter, vt);
    auto result = self->reader->read(static_cast<lib7z::Byte*>(data), *size);
    if (!result) {
        *size = 0;
        return SZ_ERROR_READ;
    }
    *size = result.value();
    return SZ_OK;
}

void InitSeqInStream(CSeqInStreamAdapter* a, lib7z::io::SequentialReader* r) {
    a->vt.Read = CSeqInStream_Read;
    a->reader = r;
}

} // anonymous namespace

namespace lib7z::codec {

class LzmaDecoder : public ICoder {
    CLzmaDec _state;
    bool _propsSet;
    bool _finishStream; // true = full decode (LZMA_FINISH_END)

    std::vector<Byte> _inBuf;

  public:
    LzmaDecoder() : _propsSet(false), _finishStream(false) { LzmaDec_CONSTRUCT(&_state); }

    ~LzmaDecoder() override { LzmaDec_Free(&_state, &g_AlignedAlloc); }

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        SRes res = LzmaDec_Allocate(&_state, data, static_cast<unsigned>(size), &g_AlignedAlloc);
        if (res != SZ_OK)
            return fromSRes(res);
        _propsSet = true;
        _inBuf.resize(1 << 20); // 1 MB input buffer
        return {};
    }

    auto setFinishMode(UInt32 finishMode) -> VoidResult override {
        _finishStream = (finishMode != 0);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64> outSize, IProgress* progress) -> VoidResult override {
        if (!_propsSet)
            return ErrorCode::InvalidArg;

        LzmaDec_Init(&_state);

        ELzmaFinishMode finishMode = _finishStream ? LZMA_FINISH_END : LZMA_FINISH_ANY;

        // For simplicity in the pilot: read all input, decode, write all output.
        // Full streaming decode with partial reads will be added in Phase 4.
        std::vector<Byte> inputData;
        if (inSize.has_value()) {
            inputData.resize(static_cast<size_t>(inSize.value()));
            Z7_TRY(inStream.readExact(inputData.data(), inputData.size()));
        } else {
            // Read all available input
            Byte buf[65536];
            while (true) {
                auto r = inStream.read(buf, sizeof(buf));
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (n == 0)
                    break;
                inputData.insert(inputData.end(), buf, buf + n);
                if (progress && !progress->onProgress(nullptr, nullptr))
                    return ErrorCode::ProgressAbort;
            }
        }

        // Decode until the declared length or the end marker; compressed size
        // cannot be used to guess an upper bound for the decoded data.
        SizeT inputPosition = 0;
        UInt64 written = 0;
        Byte output[65536];
        for (;;) {
            SizeT capacity = sizeof(output);
            if (outSize)
                capacity = (SizeT)std::min<UInt64>(capacity, *outSize - written);
            SizeT consumed = inputData.size() - inputPosition, produced = capacity;
            ELzmaStatus status;
            SRes result =
                LzmaDec_DecodeToBuf(&_state, output, &produced, inputData.data() + inputPosition, &consumed,
                                    outSize && capacity == *outSize - written ? finishMode : LZMA_FINISH_ANY, &status);
            if (result != SZ_OK)
                return fromSRes(result);
            inputPosition += consumed;
            written += produced;
            Z7_TRY(outStream.writeExact(output, produced));
            if (status == LZMA_STATUS_FINISHED_WITH_MARK) {
                if (outSize && written != *outSize)
                    return ErrorCode::UnexpectedEnd;
                break;
            }
            if (outSize && written == *outSize) {
                if (_finishStream && status != LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK)
                    return ErrorCode::DataError;
                break;
            }
            if (!produced && !consumed)
                return ErrorCode::UnexpectedEnd;
            if (progress) {
                UInt64 used = inputPosition;
                if (!progress->onProgress(&used, &written))
                    return ErrorCode::ProgressAbort;
            }
        }
        if (!outSize && inputPosition != inputData.size())
            return ErrorCode::DataError;

        return {};
    }
};

// Registration
struct LzmaDecoderReg {
    LzmaDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30101, "LZMA", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<LzmaDecoder>(); },
            nullptr // encoder registered separately
        );
    }
};
static LzmaDecoderReg g_lzmaDecoderReg;

} // namespace lib7z::codec

// Anchor: force linker to pull in this translation unit
void __lzma_decoder_reg_anchor() {}
