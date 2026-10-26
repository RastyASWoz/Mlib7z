// XPRESS Huffman chunks: little-endian 16-bit refill, MSB-first codes.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"

#include <array>
#include <vector>

namespace lib7z::codec {
namespace {
class XpressDecoder : public ICoder {
  public:
    auto code(io::SequentialReader& source, io::SequentialWriter& destination, std::optional<UInt64>,
              std::optional<UInt64> expected, IProgress*) -> VoidResult override {
        if (!expected || *expected > SIZE_MAX)
            return ErrorCode::InvalidArg;
        std::vector<Byte> input;
        Byte buffer[65536];
        for (;;) {
            auto result = source.read(buffer, sizeof(buffer));
            if (!result)
                return result.error();
            if (!result.value())
                break;
            input.insert(input.end(), buffer, buffer + result.value());
        }
        if (input.size() < 260)
            return ErrorCode::DataError;
        std::array<UInt32, 16> counts{}, codes{}, starts{};
        std::array<Byte, 512> levels{};
        std::vector<UInt16> symbols;
        for (unsigned i = 0; i < 256; ++i) {
            levels[i * 2] = input[i] & 15;
            levels[i * 2 + 1] = input[i] >> 4;
        }
        for (auto length : levels)
            if (length)
                ++counts[length];
        UInt32 code = 0, start = 0;
        for (unsigned length = 1; length <= 15; ++length) {
            code = (code + counts[length - 1]) << 1;
            if (code + counts[length] > (UInt32(1) << length))
                return ErrorCode::DataError;
            codes[length] = code;
            starts[length] = start;
            start += counts[length];
            for (unsigned symbol = 0; symbol < levels.size(); ++symbol)
                if (levels[symbol] == length)
                    symbols.push_back((UInt16)symbol);
        }
        if (code + counts[15] != (1u << 15))
            return ErrorCode::DataError;
        SizeT position = 260;
        UInt32 value = ((UInt32)GetUi16(input.data() + 256) << 16) | GetUi16(input.data() + 258);
        unsigned used = 0;
        auto consume = [&](unsigned bits) {
            value <<= bits;
            used += bits;
            if (used > 16) {
                if (input.size() - position < 2)
                    return false;
                used -= 16;
                value |= (UInt32)GetUi16(input.data() + position) << used;
                position += 2;
            }
            return true;
        };
        std::vector<Byte> output;
        for (;;) {
            UInt32 symbol = UINT32_MAX;
            for (unsigned length = 1; length <= 15; ++length) {
                UInt32 prefix = value >> (32 - length);
                if (prefix >= codes[length] && prefix - codes[length] < counts[length]) {
                    symbol = symbols[starts[length] + prefix - codes[length]];
                    if (!consume(length))
                        return ErrorCode::DataError;
                    break;
                }
            }
            if (symbol == UINT32_MAX)
                return ErrorCode::DataError;
            if (output.size() == *expected) {
                if (symbol != 256 || value || position != input.size())
                    return ErrorCode::DataError;
                break;
            }
            if (symbol < 256)
                output.push_back((Byte)symbol);
            else {
                unsigned distanceBits = (symbol - 256) >> 4;
                UInt32 length = symbol & 15;
                if (length == 15) {
                    if (position == input.size())
                        return ErrorCode::UnexpectedEnd;
                    length = input[position++];
                    if (length == 255) {
                        if (input.size() - position < 2)
                            return ErrorCode::UnexpectedEnd;
                        length = GetUi16(input.data() + position);
                        position += 2;
                    } else
                        length += 15;
                }
                length += 3;
                UInt32 distance = 1;
                if (distanceBits) {
                    distance = (UInt32(1) << distanceBits) + (value >> (32 - distanceBits));
                    if (!consume(distanceBits))
                        return ErrorCode::DataError;
                }
                if (distance > output.size() || length > *expected - output.size())
                    return ErrorCode::DataError;
                for (UInt32 i = 0; i < length; ++i)
                    output.push_back(output[output.size() - distance]);
            }
        }
        return destination.writeExact(output.data(), output.size());
    }
};
struct XpressRegistration {
    XpressRegistration() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40204, "Xpress", 1, 1, false, false, true},
            [] { return std::make_unique<XpressDecoder>(); }, nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
