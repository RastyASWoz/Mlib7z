// RAR5 scalar LZ/Huffman and standard filters, adapted from the retained
// upstream algorithm reference. Reader only; no COM model or RAR encoding.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Rar5Filters.h"
#include "RarWindow.h"
#include "Rar5Memory.h"

#include <algorithm>
#include <array>

namespace lib7z::codec {
namespace {
class Rar5Decoder : public ICoder {
    unsigned _bits = 22;
    bool _keep = false, _ready = false, _strict = true;
    rar::Dictionary _dictionary;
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
    static void applyFilter(const rar::Filter& filter, Byte* data, std::vector<Byte>& scratch) {
        Byte* output = nullptr;
        if (filter.type == FILTER_DELTA) {
            scratch.resize(std::max<SizeT>(filter.size, 1));
            output = scratch.data();
        }
        if (!applyRar5Filter(filter.type, data, filter.size, filter.offset, filter.registers[0], output))
            throw rar::Invalid{ErrorCode::Unsupported};
        if (output)
            std::copy_n(output, filter.size, data);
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
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64> inSize,
              std::optional<UInt64> expected, IProgress* progress) -> VoidResult override {
        if (!expected)
            return ErrorCode::InvalidArg;
        if (!_keep) {
            _reps.fill(0);
            _last = 0;
            _ready = false;
        }
        constexpr UInt32 kMaxFilterSize = 1u << 22;
        SizeT distanceLimit = SizeT(1) << _bits;
        _dictionary.prepare(rar::rar5DictionaryCapacity(distanceLimit, *expected, _keep), _keep);
        rar::WindowWriter window(_dictionary, output, progress, applyFilter, *expected, distanceLimit);
        auto match = [&](UInt64 distance, UInt32 count) {
            window.copy(distance, count);
            _last = count;
        };
        try {
            rar::Bits bits(input, inSize, progress, window.written());
            bool last = false;
            while (!last) {
                bits.limit(bits.inputLimit());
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
                UInt64 blockStart = bits.position();
                UInt64 blockBits = (UInt64)(size - 1) * 8 + (flags & 7) + 1;
                if (blockBits > bits.inputLimit() - blockStart)
                    throw rar::Invalid{};
                bits.limit(blockStart + blockBits);
                last = (flags & 0x40) != 0;
                if (flags & 0x80)
                    tables(bits);
                else if (!_ready && blockBits)
                    throw rar::Invalid{};
                UInt32 symbol = 0;
                bool pending = false;
                while (pending || bits.position() < bits.limit()) {
                    if (!pending)
                        symbol = _main.decode(bits);
                    pending = false;
                    if (symbol < 256) {
                        SizeT available;
                        Byte* destination = window.literalData(available);
                        SizeT count = 0;
                        for (;;) {
                            destination[count++] = (Byte)symbol;
                            if (count == available || bits.position() == bits.limit())
                                break;
                            symbol = _main.decode(bits);
                            if (symbol >= 256) {
                                pending = true;
                                break;
                            }
                        }
                        window.commitLiterals(count);
                    } else if (symbol == 256) {
                        UInt32 offset = integer(bits), sizeValue = integer(bits);
                        unsigned type = bits.read(3), channels = 0;
                        if (type == 0)
                            channels = bits.read(5) + 1;
                        UInt64 position = window.position();
                        if (type > FILTER_ARM || offset > *expected - position ||
                            sizeValue > *expected - position - offset || sizeValue > kMaxFilterSize)
                            throw rar::Invalid{ErrorCode::Unsupported};
                        window.addFilter({position + offset, sizeValue, type, {channels}}, false);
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
            bits.finish(_strict ? 0 : 15);
            if (inSize && bits.bytesUsed() != *inSize)
                throw rar::Invalid{ErrorCode::UnexpectedEnd};
            window.finish();
            return {};
        } catch (const rar::Invalid& error) {
            _ready = false;
            _dictionary.reset();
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
