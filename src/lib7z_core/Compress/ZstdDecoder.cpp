// Modern stream adapter for the existing pure-C Zstandard decoder.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "ZstdDec.h"

#include <memory>
#include <vector>

namespace lib7z::codec {
namespace {
struct ZstdDeleter {
    void operator()(CZstdDec* decoder) const { ZstdDec_Destroy(decoder); }
};

class ZstdDecoder : public ICoder {
    std::unique_ptr<CZstdDec, ZstdDeleter> _decoder{ZstdDec_Create(&g_AlignedAlloc, &g_BigAlloc)};

  public:
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64>,
              std::optional<UInt64> outputSize, IProgress* progress) -> VoidResult override {
        if (!_decoder)
            return ErrorCode::OutOfMemory;
        std::vector<Byte> encoded;
        Byte buffer[65536];
        for (;;) {
            auto result = input.read(buffer, sizeof(buffer));
            if (!result)
                return result.error();
            if (!result.value())
                break;
            encoded.insert(encoded.end(), buffer, buffer + result.value());
        }
        CZstdDecState state{};
        ZstdDecState_Clear(&state);
        state.inBuf = encoded.data();
        state.inLim = encoded.size();
        if (outputSize) {
            state.outSize_Defined = True;
            state.outSize = *outputSize;
        }
        ZstdDec_Init(_decoder.get());
        UInt64 written = 0;
        for (;;) {
            SizeT previousInput = state.inPos;
            UInt64 previousOutput = state.outProcessed;
            SRes result = ZstdDec_Decode(_decoder.get(), &state);
            SizeT available = state.winPos - state.wrPos;
            if (available) {
                Z7_TRY(output.writeExact(state.win + state.wrPos, available));
                state.wrPos += available;
                written += available;
            }
            bool stop = result != SZ_OK || state.status == ZSTD_STATUS_OUT_REACHED ||
                        (state.inPos == state.inLim && ZstdDecState_DOES_NEED_MORE_INPUT_OR_FINISHED_FRAME(&state));
            if (stop) {
                CZstdDecResInfo info{};
                ZstdDec_GetResInfo(_decoder.get(), &state, result, &info);
                if (info.decode_SRes == SZ_ERROR_MEM)
                    return ErrorCode::OutOfMemory;
                if (info.decode_SRes == SZ_ERROR_UNSUPPORTED)
                    return ErrorCode::Unsupported;
                if (info.decode_SRes == SZ_ERROR_CRC)
                    return ErrorCode::CRCError;
                if (info.decode_SRes == SZ_ERROR_INPUT_EOF)
                    return ErrorCode::UnexpectedEnd;
                if (info.decode_SRes != SZ_OK || info.is_NonFinishedFrame || info.extraSize ||
                    state.inPos != state.inLim || (outputSize && written != *outputSize))
                    return ErrorCode::DataError;
                return {};
            }
            if (state.inPos == previousInput && state.outProcessed == previousOutput && !available)
                return ErrorCode::DataError;
            if (progress) {
                UInt64 consumed = state.inPos;
                if (!progress->onProgress(&consumed, &written))
                    return ErrorCode::ProgressAbort;
            }
        }
    }
};

struct ZstdRegistration {
    ZstdRegistration() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x4F71101, "Zstd", 1, 1, false, false, true},
            [] { return std::make_unique<ZstdDecoder>(); }, nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
