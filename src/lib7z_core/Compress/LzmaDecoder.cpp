// LzmaDecoder.cpp — LZMA decoder wrapping C/LzmaDec.c
// Replaces: CPP/7zip/Compress/LzmaDecoder.cpp (COM-based CDecoder)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

// C layer headers (C/ is in the include path from lib7z_algo)
#include "LzmaDec.h"
#include "Alloc.h"

namespace lib7z::codec {

class LzmaDecoder : public ICoder {
    static constexpr SizeT kOutStep = 1 << 20;
    CLzmaDec _state;
    bool     _propsSet;
    bool     _finishStream;  // true = full decode (LZMA_FINISH_END)

    std::vector<Byte> _inBuf;

public:
    LzmaDecoder() : _propsSet(false), _finishStream(false) {
        LzmaDec_CONSTRUCT(&_state);
    }

    ~LzmaDecoder() override {
        LzmaDec_Free(&_state, &g_AlignedAlloc);
    }

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        SRes res = LzmaDec_Allocate(&_state, data, static_cast<unsigned>(size), &g_AlignedAlloc);
        if (res != SZ_OK) return fromSRes(res);
        _propsSet = true;
        _inBuf.resize(1 << 20); // 1 MB input buffer
        return {};
    }

    auto setFinishMode(UInt32 finishMode) -> VoidResult override {
        _finishStream = (finishMode != 0);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream,
              std::optional<UInt64> inSize, std::optional<UInt64> outSize,
              IProgress* progress) -> VoidResult override
    {
        if (!_propsSet) return ErrorCode::InvalidArg;

        LzmaDec_Init(&_state);

        SizeT inPos = 0, inLimit = 0, wrPos = _state.dicPos;
        UInt64 inputRead = 0, inputProcessed = 0, outProcessed = 0;
        bool inputEnded = false;
        for (;;) {
            if (inPos == inLimit && !inputEnded) {
                SizeT request = _inBuf.size();
                if (inSize) request = static_cast<SizeT>(std::min<UInt64>(request, *inSize - inputRead));
                inPos = inLimit = 0;
                if (request != 0) {
                    auto read = inStream.read(_inBuf.data(), request);
                    if (!read) return read.error();
                    inLimit = read.value();
                    inputRead += inLimit;
                    if (inLimit == 0 && inSize && inputRead != *inSize)
                        return ErrorCode::UnexpectedEnd;
                }
                inputEnded = inLimit == 0;
            }

            // Accumulate directly in the native dictionary. Flush at 1 MiB
            // steps, or at its end when the dictionary is smaller than a step.
            const SizeT dicPos = _state.dicPos;
            const SizeT next = wrPos + std::min(kOutStep, _state.dicBufSize - wrPos);
            SizeT size = next - dicPos;
            ELzmaFinishMode finishMode = LZMA_FINISH_ANY;
            if (outSize && size >= *outSize - outProcessed) {
                size = static_cast<SizeT>(*outSize - outProcessed);
                if (_finishStream) finishMode = LZMA_FINISH_END;
            }
            SizeT consumed = inLimit - inPos;
            ELzmaStatus status;
            const SRes result = LzmaDec_DecodeToDic(&_state, dicPos + size,
                _inBuf.data() + inPos, &consumed, finishMode, &status);
            inPos += consumed;
            inputProcessed += consumed;
            const SizeT produced = _state.dicPos - dicPos;
            outProcessed += produced;

            // Even a zero-length output must initialize the range coder, which
            // can require several short input reads before it can finish.
            const bool outFinished = outSize && outProcessed == *outSize;
            const bool needStop = result != SZ_OK || (!produced && !consumed)
                || status == LZMA_STATUS_FINISHED_WITH_MARK
                || (outFinished && status != LZMA_STATUS_NEEDS_MORE_INPUT);
            if (needStop || produced >= size) {
                Z7_TRY(outStream.writeExact(_state.dic + wrPos, _state.dicPos - wrPos));
                // Flush before wrapping so no dictionary bytes are overwritten.
                if (_state.dicPos == _state.dicBufSize) _state.dicPos = 0;
                wrPos = _state.dicPos;
                if (needStop) {
                    if (result != SZ_OK) return fromSRes(result);
                    if (status == LZMA_STATUS_FINISHED_WITH_MARK) {
                        if (outSize && outProcessed != *outSize) return ErrorCode::UnexpectedEnd;
                        if (!outSize) {
                            // Preserve rejection of trailing bytes for streams
                            // whose output length is determined by the EOS.
                            if (inPos != inLimit || (inSize && inputProcessed != *inSize))
                                return ErrorCode::DataError;
                            if (!inSize) {
                                auto tail = inStream.read(_inBuf.data(), 1);
                                if (!tail) return tail.error();
                                if (tail.value() != 0) return ErrorCode::DataError;
                            }
                        }
                        return {};
                    }
                    if (outFinished && status != LZMA_STATUS_NEEDS_MORE_INPUT) {
                        if (_finishStream && status != LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK)
                            return ErrorCode::DataError;
                        return {};
                    }
                    return ErrorCode::UnexpectedEnd;
                }
            }
            if (progress && !progress->onProgress(&inputProcessed, &outProcessed))
                return ErrorCode::ProgressAbort;
        }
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

