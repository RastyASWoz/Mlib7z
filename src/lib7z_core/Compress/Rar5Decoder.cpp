// RAR5 scalar LZ/Huffman and standard filters, adapted from the retained
// upstream algorithm reference. Reader only; no COM model or RAR encoding.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Rar5Filters.h"
#include "RarBits.h"

#include <algorithm>
#include <array>

namespace lib7z::codec {
namespace {
class Rar5Decoder : public ICoder {
    unsigned _bits = 22;
    bool _keep = false, _ready = false, _strict = true;
    std::vector<Byte> _history;
    std::array<UInt64, 4> _reps{};
    UInt32 _last = 0;
    rar::Huffman _main, _distance, _length, _align;
    bool _aligned = false;
    static UInt32 length(rar::Bits& bits, UInt32 slot) {
        if (slot < 8)
            return slot + 2;
        unsigned count = (slot >> 2) - 1;
        return ((4 | (slot & 3)) << count) + bits.read(count) + 2;
    }
    void tables(rar::Bits& bits) {
        Byte levels[20];
        rar::levelTable(bits, levels);
        rar::Huffman decoder;
        decoder.build(levels, 20);
        Byte lengths[306 + 64 + 16 + 44];
        for (unsigned i = 0; i < sizeof(lengths);) {
            UInt32 symbol = decoder.decode(bits);
            if (symbol < 16)
                lengths[i++] = (Byte)symbol;
            else {
                unsigned count = rar::repeatCount(bits, symbol);
                Byte value = 0;
                if (symbol < 18) {
                    if (!i)
                        throw rar::Invalid{};
                    value = lengths[i - 1];
                }
                if (count > sizeof(lengths) - i)
                    count = (unsigned)sizeof(lengths) - i;
                while (count--)
                    lengths[i++] = value;
            }
        }
        _main.build(lengths, 306);
        _distance.build(lengths + 306, 64);
        _align.build(lengths + 370, 16);
        _length.build(lengths + 386, 44);
        _aligned = false;
        for (unsigned i = 370; i < 386; ++i)
            if (lengths[i] != 4)
                _aligned = true;
        _ready = true;
    }
    static UInt32 integer(rar::Bits& bits) {
        unsigned count = bits.read(2) + 1;
        UInt32 value = 0;
        for (unsigned i = 0; i < count; ++i)
            value |= bits.read(8) << (i * 8);
        return value;
    }

  public:
    auto setDecoderProperties(const Byte* bytes, SizeT size) -> VoidResult override {
        if (!size || bytes[0] < 17 || bytes[0] > 30)
            return ErrorCode::Unsupported;
        _bits = bytes[0];
        return {};
    }
    auto setFinishMode(UInt32 mode) -> VoidResult override {
        _strict = mode != 0;
        return {};
    }
    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; ++i)
            if (props[i].id == CoderPropID::KeepHistory) {
                auto value = std::get_if<bool>(&props[i].value);
                if (!value)
                    return ErrorCode::InvalidArg;
                _keep = *value;
            }
        return {};
    }
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64>,
              std::optional<UInt64> expected, IProgress*) -> VoidResult override {
        if (!expected || *expected > SIZE_MAX)
            return ErrorCode::InvalidArg;
        if (!_keep) {
            _history.clear();
            _reps.fill(0);
            _last = 0;
            _ready = false;
        }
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
        struct Filter {
            SizeT start, size;
            unsigned type, channels;
        };
        std::vector<Filter> filters;
        std::vector<Byte> window = _history;
        SizeT start = window.size();
        auto match = [&](UInt64 distance, UInt32 count) {
            if (!distance || distance > window.size() || distance > (UInt64(1) << _bits) ||
                count > *expected - (window.size() - start))
                throw rar::Invalid{};
            for (UInt32 i = 0; i < count; ++i)
                window.push_back(window[window.size() - (SizeT)distance]);
            _last = count;
        };
        try {
            rar::Bits bits(encoded.data(), encoded.size());
            bool last = false;
            while (!last) {
                bits.limit(encoded.size() * 8);
                bits.align();
                UInt32 flags = bits.read(8), checksum = bits.read(8) ^ flags;
                unsigned bytes = ((flags >> 3) & 3) + 1;
                if (bytes > 3)
                    throw rar::Invalid{};
                UInt32 size = 0;
                for (unsigned i = 0; i < bytes; ++i) {
                    UInt32 byte = bits.read(8);
                    checksum ^= byte;
                    size |= byte << (i * 8);
                }
                if (checksum != 0x5A || !size)
                    throw rar::Invalid{};
                SizeT blockStart = bits.position();
                SizeT blockBits = (SizeT)(size - 1) * 8 + (flags & 7) + 1;
                if (blockBits > encoded.size() * 8 - blockStart)
                    throw rar::Invalid{};
                bits.limit(blockStart + blockBits);
                last = (flags & 0x40) != 0;
                if (flags & 0x80)
                    tables(bits);
                else if (!_ready && blockBits)
                    throw rar::Invalid{};
                while (bits.position() < bits.limit()) {
                    UInt32 symbol = _main.decode(bits);
                    if (symbol < 256) {
                        if (window.size() - start >= *expected)
                            throw rar::Invalid{};
                        window.push_back((Byte)symbol);
                    } else if (symbol == 256) {
                        UInt32 offset = integer(bits), sizeValue = integer(bits);
                        unsigned type = bits.read(3), channels = 0;
                        if (type == 0)
                            channels = bits.read(5) + 1;
                        SizeT position = window.size() - start;
                        if (type > 3 || offset > *expected - position || sizeValue > *expected - position - offset ||
                            sizeValue > (1u << 22))
                            throw rar::Invalid{ErrorCode::Unsupported};
                        position += offset;
                        if (!filters.empty() && position < filters.back().start + filters.back().size)
                            throw rar::Invalid{};
                        filters.push_back({position, sizeValue, type, channels});
                    } else if (symbol == 257) {
                        if (!_last)
                            throw rar::Invalid{};
                        match(_reps[0], _last);
                    } else if (symbol < 262) {
                        unsigned index = symbol - 258;
                        UInt64 distance = _reps[index];
                        for (unsigned i = index; i > 0; --i)
                            _reps[i] = _reps[i - 1];
                        _reps[0] = distance;
                        match(distance, length(bits, _length.decode(bits)));
                    } else {
                        UInt32 count = length(bits, symbol - 262), slot = _distance.decode(bits);
                        UInt64 distance = slot;
                        if (slot >= 4) {
                            unsigned extra = (slot - 2) >> 1;
                            distance = UInt64(2 | (slot & 1)) << extra;
                            if (extra >= 4) {
                                count += (extra >= 7) + (extra >= 12) + (extra >= 17);
                                if (_aligned) {
                                    distance += UInt64(bits.read(extra - 4)) << 4;
                                    distance += _align.decode(bits);
                                } else
                                    distance += bits.read(extra);
                            } else
                                distance += bits.read(extra);
                        }
                        ++distance;
                        _reps[3] = _reps[2];
                        _reps[2] = _reps[1];
                        _reps[1] = _reps[0];
                        _reps[0] = distance;
                        match(distance, count);
                    }
                }
            }
            if (window.size() - start != *expected)
                throw rar::Invalid{};
            // Final byte may contain unused padding bits; no further blocks.
            SizeT used = (bits.position() + 7) / 8;
            if (used > encoded.size() || encoded.size() - used > (_strict ? 0u : 15u))
                throw rar::Invalid{};
            std::vector<Byte> decoded(window.begin() + start, window.end());
            for (const auto& filter : filters) {
                if (filter.start > decoded.size() || filter.size > decoded.size() - filter.start)
                    throw rar::Invalid{};
                Byte* source = decoded.data() + filter.start;
                if (filter.type == 0) {
                    std::vector<Byte> temporary(filter.size);
                    if (!applyRar5Filter(filter.type, source, filter.size, filter.start, filter.channels,
                                         temporary.data()))
                        throw rar::Invalid{ErrorCode::Unsupported};
                    std::copy(temporary.begin(), temporary.end(), source);
                } else if (!applyRar5Filter(filter.type, source, filter.size, filter.start, 0, nullptr))
                    throw rar::Invalid{ErrorCode::Unsupported};
            }
            SizeT keep = (SizeT)std::min<UInt64>(window.size(), UInt64(1) << _bits);
            _history.assign(window.end() - keep, window.end());
            return output.writeExact(decoded.data(), decoded.size());
        } catch (const rar::Invalid& error) {
            _ready = false;
            _history.clear();
            return error.error;
        }
    }
};
struct Registration {
    Registration() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40302, "RAR5", 1, 1, false, false, true}, [] { return std::make_unique<Rar5Decoder>(); },
            nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
