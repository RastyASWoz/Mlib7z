// LZFSE framed decoder: strict complete input / block output, internal static C backend.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"

#include <cstring>
#include <memory>
#if defined(_MSC_VER)
    #pragma warning(push)
#endif
extern "C" {
#include "C/lzfse/lzfse_internal.h"
}
#if defined(_MSC_VER)
    #pragma warning(pop)
#endif
namespace lib7z::codec {
namespace {
constexpr SizeT kLimit = 256u << 20;
struct Block {
    SizeT begin, end;
    UInt64 raw;
    bool last;
};
static auto inspect(const std::vector<Byte>& input, SizeT length) -> Result<std::vector<Block>> {
    std::vector<Block> blocks;
    SizeT position = 0;
    UInt64 output = 0;
    while (position < length) {
        if (length - position < 4)
            return ErrorCode::UnexpectedEnd;
        UInt32 magic = GetUi32(input.data() + position);
        SizeT header = 0;
        UInt64 payload = 0, raw = 0;
        bool last = false;
        if (magic == LZFSE_ENDOFSTREAM_BLOCK_MAGIC) {
            header = 4;
            last = true;
        } else {
            if (length - position < 8)
                return ErrorCode::UnexpectedEnd;
            raw = GetUi32(input.data() + position + 4);
            if (magic == LZFSE_UNCOMPRESSED_BLOCK_MAGIC) {
                header = 8;
                payload = raw;
            } else if (magic == LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC) {
                if (length - position < 12)
                    return ErrorCode::UnexpectedEnd;
                header = 12;
                payload = GetUi32(input.data() + position + 8);
            } else if (magic == LZFSE_COMPRESSEDV1_BLOCK_MAGIC) {
                header = sizeof(lzfse_compressed_block_header_v1);
                if (header > length - position)
                    return ErrorCode::UnexpectedEnd;
                payload = UInt64(GetUi32(input.data() + position + 20)) + GetUi32(input.data() + position + 24);
                if (payload != GetUi32(input.data() + position + 8))
                    return ErrorCode::DataError;
            } else if (magic == LZFSE_COMPRESSEDV2_BLOCK_MAGIC) {
                if (length - position < 32)
                    return ErrorCode::UnexpectedEnd;
                UInt64 first = GetUi64(input.data() + position + 8), second = GetUi64(input.data() + position + 16);
                header = GetUi32(input.data() + position + 24);
                if (header < 32 || header > sizeof(lzfse_compressed_block_header_v2))
                    return ErrorCode::DataError;
                payload = ((first >> 20) & 0xFFFFF) + ((second >> 40) & 0xFFFFF);
            } else
                return ErrorCode::DataError;
        }
        if (raw > kLimit - output)
            return ErrorCode::Unsupported;
        output += raw;
        if (header > length - position || payload > length - position - header)
            return ErrorCode::UnexpectedEnd;
        SizeT end = position + header + (SizeT)payload;
        blocks.push_back({position, end, raw, last});
        if (blocks.size() > 1000000)
            return ErrorCode::Unsupported;
        position = end;
        if (last) {
            if (position != length)
                return ErrorCode::DataError;
            return blocks;
        }
    }
    return ErrorCode::UnexpectedEnd;
}
class LzfseDecoder : public ICoder {
    UInt64 _processed = 0;

  public:
    auto setDecoderProperties(const Byte*, SizeT size) -> VoidResult override {
        return size ? VoidResult(ErrorCode::Unsupported) : VoidResult{};
    }
    auto processedInputSize() const -> Result<UInt64> override { return _processed; }
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64> inputSize,
              std::optional<UInt64> outputSize, IProgress* progress) -> VoidResult override {
        _processed = 0;
        if ((inputSize && *inputSize > kLimit) || (outputSize && *outputSize > kLimit))
            return ErrorCode::Unsupported;
        if (progress && !progress->onProgress(nullptr, nullptr))
            return ErrorCode::ProgressAbort;
        std::vector<Byte> source;
        if (inputSize) {
            source.resize((SizeT)*inputSize);
            Z7_TRY(input.readExact(source.data(), source.size()));
        } else {
            Byte bytes[65536];
            for (;;) {
                auto size = input.read(bytes, sizeof(bytes));
                if (!size)
                    return size.error();
                if (!size.value())
                    break;
                if (size.value() > sizeof(bytes) || size.value() > kLimit - source.size())
                    return ErrorCode::Unsupported;
                source.insert(source.end(), bytes, bytes + size.value());
            }
        }
        SizeT length = source.size();
        source.resize(length + 32, 0); // bounded lookahead arithmetic in the C backend
        auto blocks = inspect(source, length);
        if (!blocks)
            return blocks.error();
        UInt64 declared = 0;
        for (const auto& block : blocks.value())
            declared += block.raw;
        if (outputSize && declared != *outputSize)
            return ErrorCode::DataError;
        std::vector<Byte> bytes((SizeT)declared + 64, 0);
        auto state = std::make_unique<lzfse_decoder_state>();
        state->src_begin = source.data();
        state->src = source.data();
        state->dst_begin = bytes.data();
        state->dst = bytes.data();
        UInt64 produced = 0;
        for (const auto& block : blocks.value()) {
            if (state->src != source.data() + block.begin)
                return ErrorCode::DataError;
            state->src_end = source.data() + block.end;
            state->dst_end = bytes.data() + (SizeT)(produced + block.raw) + 1;
            int result = lzfse_decode(state.get());
            UInt64 actual = UInt64(state->dst - bytes.data());
            if (result == LZFSE_STATUS_ERROR || result == LZFSE_STATUS_DST_FULL)
                return ErrorCode::DataError;
            if (state->src != source.data() + block.end || state->block_magic != LZFSE_NO_BLOCK_MAGIC ||
                actual != produced + block.raw)
                return ErrorCode::DataError;
            if (block.last) {
                if (result != LZFSE_STATUS_OK || !state->end_of_stream)
                    return ErrorCode::DataError;
            } else if (result != LZFSE_STATUS_SRC_EMPTY || state->end_of_stream)
                return ErrorCode::UnexpectedEnd;
            produced = actual;
            if (progress) {
                UInt64 used = block.end;
                if (!progress->onProgress(&used, &produced))
                    return ErrorCode::ProgressAbort;
            }
        }
        if (produced != declared)
            return ErrorCode::DataError;
        _processed = length;
        for (SizeT at = 0; at < (SizeT)produced;) {
            SizeT size = std::min<SizeT>(65536, (SizeT)produced - at);
            Z7_TRY(output.writeExact(bytes.data() + at, size));
            at += size;
            if (progress) {
                UInt64 done = at;
                if (!progress->onProgress(&_processed, &done))
                    return ErrorCode::ProgressAbort;
            }
        }
        return {};
    }
};
struct Register {
    Register() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40207, "LZFSE", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<LzfseDecoder>(); }, nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
