// Unix compress LZW: groups of eight codes, width changes and block-mode CLEAR.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <algorithm>
#include <vector>
namespace lib7z::codec {
namespace {
class ZDecoder : public ICoder {
  public:
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64>,
              std::optional<UInt64> expected, IProgress* progress) -> VoidResult override {
        constexpr SizeT limit = 256u << 20;
        std::vector<Byte> data;
        Byte buffer[65536];
        for (;;) {
            auto size = input.read(buffer, sizeof(buffer));
            if (!size)
                return size.error();
            if (!size.value())
                break;
            if (size.value() > sizeof(buffer) || size.value() > limit - data.size())
                return ErrorCode::Unsupported;
            data.insert(data.end(), buffer, buffer + size.value());
        }
        if (data.size() < 3 || data[0] != 0x1F || data[1] != 0x9D || (data[2] & 0x60))
            return ErrorCode::DataError;
        unsigned maxbits = data[2] & 31, width = 9;
        if (maxbits < 9 || maxbits > 16)
            return ErrorCode::Unsupported;
        bool block = (data[2] & 128) != 0;
        UInt32 capacity = 1u << maxbits, next = block ? 257u : 256u;
        std::vector<UInt32> prefix(capacity);
        std::vector<Byte> suffix(capacity), stack(capacity);
        SizeT position = 3, group = 0, groupSize = 0;
        unsigned bit = 0;
        Int32 previous = -1;
        UInt64 written = 0;
        SizeT buffered = 0;
        auto flush = [&]() -> VoidResult {
            Z7_TRY(output.writeExact(buffer, buffered));
            buffered = 0;
            return {};
        };
        auto put = [&](Byte value) -> VoidResult {
            if (written >= limit)
                return ErrorCode::Unsupported;
            buffer[buffered++] = value;
            ++written;
            if (buffered == sizeof(buffer)) {
                Z7_TRY(flush());
                if (progress) {
                    UInt64 used = position;
                    if (!progress->onProgress(&used, &written))
                        return ErrorCode::ProgressAbort;
                }
            }
            return {};
        };
        for (;;) {
            if (previous >= 0 && next == (1u << width) && width < maxbits) {
                groupSize = 0;
                bit = 0;
                ++width;
            }
            if (!groupSize || bit == groupSize * 8) {
                group = position;
                groupSize = std::min<SizeT>(width, data.size() - position);
                position += groupSize;
                bit = 0;
                if (!groupSize)
                    break;
            }
            unsigned available = unsigned(groupSize * 8) - bit;
            if (available < width) {
                if (available > 7)
                    return ErrorCode::UnexpectedEnd;
                break;
            }
            UInt32 symbol = 0;
            for (unsigned i = 0; i < width; ++i, ++bit)
                symbol |= UInt32((data[group + bit / 8] >> (bit % 8)) & 1) << i;
            if (block && symbol == 256) {
                width = 9;
                next = 257;
                previous = -1;
                groupSize = 0;
                bit = 0;
                continue;
            }
            if (symbol > next || (symbol == next && previous < 0))
                return ErrorCode::DataError;
            UInt32 current = symbol == next ? (UInt32)previous : symbol;
            SizeT length = 0;
            while (current >= 256) {
                if (current >= next || length >= stack.size() || prefix[current] >= current)
                    return ErrorCode::DataError;
                stack[length++] = suffix[current];
                current = prefix[current];
            }
            const Byte first = (Byte)current;
            if (length >= stack.size())
                return ErrorCode::DataError;
            stack[length++] = first;
            while (length)
                Z7_TRY(put(stack[--length]));
            if (symbol == next)
                Z7_TRY(put(first));
            if (previous >= 0 && next < capacity) {
                prefix[next] = (UInt32)previous;
                suffix[next] = first;
                ++next;
            }
            previous = (Int32)symbol;
        }
        if (expected && written != *expected)
            return ErrorCode::DataError;
        Z7_TRY(flush());
        if (progress) {
            UInt64 used = position;
            if (!progress->onProgress(&used, &written))
                return ErrorCode::ProgressAbort;
        }
        return {};
    }
};
struct Register {
    Register() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40201, "Z", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<ZDecoder>(); }, nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
