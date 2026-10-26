// Bcj2Decoder.cpp - BCJ2 (4-stream x86 filter) decoder
// Method ID: 0x303011B
// Uses C/Bcj2.c for core range-coded branch extraction
// ICoder::code2() interface: 4 input streams, 1 output stream

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Bcj2.h"
#include "CpuArch.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

// BCJ2 stream indices (match C API Bcj2.h)
static constexpr unsigned kNumBcj2Streams = BCJ2_NUM_STREAMS; // 4
static constexpr unsigned STREAM_MAIN = BCJ2_STREAM_MAIN; // 0 — raw bytes
static constexpr unsigned STREAM_CALL = BCJ2_STREAM_CALL; // 1 — encoded CALL offsets
static constexpr unsigned STREAM_JUMP = BCJ2_STREAM_JUMP; // 2 — encoded JUMP offsets
static constexpr unsigned STREAM_RC = BCJ2_STREAM_RC; // 3 — range-coded decisions

// Default output buffer size per chunk

class Bcj2Decoder : public ICoder {
    CBcj2Dec _decoder;
    Byte _ipProps[4]; // IP initialization from properties

  public:
    Bcj2Decoder() {
        std::memset(&_decoder, 0, sizeof(_decoder));
        std::memset(_ipProps, 0, sizeof(_ipProps));
    }

    // BCJ2 is inherently multi-stream — single-stream code() is not supported
    auto code(io::SequentialReader&, io::SequentialWriter&, std::optional<UInt64>, std::optional<UInt64>, IProgress*)
        -> VoidResult override {
        return ErrorCode::NotImplemented;
    }

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        // 4-byte optional: x86 IP (instruction pointer) base for relative→absolute conversion
        if (size > 0) {
            if (size != 4)
                return ErrorCode::InvalidArg;
            std::memcpy(_ipProps, data, 4);
        }
        return {};
    }

    auto code2(code2_streams& streams, const std::optional<UInt64>*, const std::optional<UInt64>* outSizes,
               IProgress* progress) -> VoidResult override {
        // BCJ2 requires exactly 4 input streams and 1 output stream
        if (streams.numInStreams != kNumBcj2Streams || streams.numOutStreams != 1 || !streams.outStreams[0])
            return ErrorCode::InvalidArg;

        // All input streams except RC can be nullptr (empty)
        // RC must be valid for control data
        if (!streams.inStreams[STREAM_RC])
            return ErrorCode::InvalidArg;

        // Read all input streams into memory buffers
        std::vector<Byte> inBufs[kNumBcj2Streams];
        for (unsigned i = 0; i < kNumBcj2Streams; i++) {
            if (!streams.inStreams[i]) {
                // MAIN must always be provided
                if (i == STREAM_MAIN)
                    return ErrorCode::InvalidArg;
                continue;
            }
            Byte tmp[65536];
            for (;;) {
                auto r = streams.inStreams[i]->read(tmp, sizeof(tmp));
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (!n)
                    break;
                inBufs[i].insert(inBufs[i].end(), tmp, tmp + n);
            }
            // CALL and JUMP buffers must be 4-byte aligned
            if ((i == STREAM_CALL || i == STREAM_JUMP) && (inBufs[i].size() & 3))
                return ErrorCode::DataError;
        }

        UInt64 expected = inBufs[STREAM_MAIN].size();
        if (UINT64_MAX - expected < inBufs[STREAM_CALL].size())
            return ErrorCode::DataError;
        expected += inBufs[STREAM_CALL].size();
        if (UINT64_MAX - expected < inBufs[STREAM_JUMP].size())
            return ErrorCode::DataError;
        expected += inBufs[STREAM_JUMP].size();
        if ((outSizes && outSizes[0] && *outSizes[0] != expected) || expected > SIZE_MAX)
            return ErrorCode::DataError;
        Bcj2Dec_Init(&_decoder);
        _decoder.ip = GetUi32(_ipProps);
        for (unsigned i = 0; i < kNumBcj2Streams; ++i) {
            if (inBufs[i].empty())
                inBufs[i].reserve(1);
            _decoder.bufs[i] = inBufs[i].data();
            _decoder.lims[i] = inBufs[i].data() + inBufs[i].size();
        }
        std::vector<Byte> decoded((SizeT)expected);
        if (decoded.empty())
            decoded.reserve(1);
        _decoder.dest = decoded.data();
        _decoder.destLim = decoded.data() + decoded.size();
        SRes result = Bcj2Dec_Decode(&_decoder);
        if (result != SZ_OK || _decoder.dest != _decoder.destLim || !Bcj2Dec_IsMaybeFinished(&_decoder))
            return ErrorCode::DataError;
        for (unsigned i = 0; i < kNumBcj2Streams; ++i)
            if (_decoder.bufs[i] != _decoder.lims[i])
                return ErrorCode::DataError;
        Z7_TRY(streams.outStreams[0]->writeExact(decoded.data(), decoded.size()));
        if (progress) {
            UInt64 in = 0;
            for (const auto& buffer : inBufs)
                in += buffer.size();
            if (!progress->onProgress(&in, &expected))
                return ErrorCode::ProgressAbort;
        }
        return {};
    }
};

// Registration
static struct Bcj2Reg {
    Bcj2Reg() {
        // BCJ2: 4 input streams (MAIN, CALL, JUMP, RC), 1 output stream
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x303011B, "BCJ2", 4, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<Bcj2Decoder>(); }, nullptr);
    }
} g_bcj2Reg;

} // namespace
} // namespace lib7z::codec
