// Modern stream adapter for the existing pure-C Zstandard decoder.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "Alloc.h"
#include "ZstdDec.h"
#include <cstring>
#include <memory>

namespace lib7z::codec {
namespace {
struct ZstdDeleter { void operator()(CZstdDec* decoder) const { ZstdDec_Destroy(decoder); } };

class ZstdDecoder : public ICoder {
    std::unique_ptr<CZstdDec, ZstdDeleter> _decoder{ZstdDec_Create(&g_AlignedAlloc, &g_BigAlloc)};
public:
    auto code(io::SequentialReader& input, io::SequentialWriter& output,
              std::optional<UInt64>, std::optional<UInt64> outputSize, IProgress* progress) -> VoidResult override {
        if (!_decoder) return ErrorCode::OutOfMemory;
        Byte buffer[65536];
        CZstdDecState state{};
        ZstdDecState_Clear(&state);
        state.inBuf = buffer;
        if (outputSize) { state.outSize_Defined = True; state.outSize = *outputSize; }
        ZstdDec_Init(_decoder.get());
        UInt64 written = 0;
        UInt64 inputBase = 0;
        bool eof = false;
        bool refill = true;
        for (;;) {
            if (progress) {
                const UInt64 consumed = inputBase + state.inPos;
                if (!progress->onProgress(&consumed, &written)) return ErrorCode::ProgressAbort;
            }
            if (refill && !eof) {
                const SizeT remaining = state.inLim - state.inPos;
                if (remaining == sizeof(buffer)) return ErrorCode::DataError;
                std::memmove(buffer, buffer + state.inPos, remaining);
                inputBase += state.inPos;
                state.inPos = 0;
                state.inLim = remaining;
                auto read = input.read(buffer + remaining, sizeof(buffer) - remaining);
                if (!read) return read.error();
                state.inLim += *read;
                eof = *read == 0;
            }
            SizeT previousInput = state.inPos;
            UInt64 previousOutput = state.outProcessed;
            SRes result = ZstdDec_Decode(_decoder.get(), &state);
            SizeT available = state.winPos - state.wrPos;
            if (available) {
                Z7_TRY(output.writeExact(state.win + state.wrPos, available));
                state.wrPos += available; written += available;
            }
            if (progress) {
                const UInt64 consumed = inputBase + state.inPos;
                if (!progress->onProgress(&consumed, &written)) return ErrorCode::ProgressAbort;
            }
            refill = state.status == ZSTD_STATUS_NEEDS_MORE_INPUT ||
                (state.inPos == state.inLim && state.status == ZSTD_STATUS_FINISHED_FRAME);
            const bool stop = result != SZ_OK || state.status == ZSTD_STATUS_OUT_REACHED || (eof && refill);
            if (stop) {
                CZstdDecResInfo info{};
                ZstdDec_GetResInfo(_decoder.get(), &state, result, &info);
                if (info.decode_SRes == SZ_ERROR_MEM) return ErrorCode::OutOfMemory;
                if (info.decode_SRes == SZ_ERROR_UNSUPPORTED) return ErrorCode::Unsupported;
                if (info.decode_SRes == SZ_ERROR_CRC) return ErrorCode::CRCError;
                if (info.decode_SRes == SZ_ERROR_INPUT_EOF) return ErrorCode::UnexpectedEnd;
                if (info.decode_SRes != SZ_OK || info.is_NonFinishedFrame || info.extraSize
                    || state.inPos != state.inLim || (outputSize && written != *outputSize)) return ErrorCode::DataError;
                if (!eof) {
                    auto read = input.read(buffer, 1);
                    if (!read) return read.error();
                    if (*read) return ErrorCode::DataError;
                }
                return {};
            }
            if (!refill && state.inPos == previousInput && state.outProcessed == previousOutput && !available)
                return ErrorCode::DataError;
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
}
}
