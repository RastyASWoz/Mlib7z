// Shared scalar RAR bit input and canonical Huffman codes; no COM dependencies.
#ifndef LIB7Z_RAR_BITS_H
#define LIB7Z_RAR_BITS_H
#include "lib7z/types.h"

#include <array>
#include <vector>

namespace lib7z::codec::rar {
struct Invalid {
    ErrorCode error = ErrorCode::DataError;
};
class Bits {
    const Byte* _data;
    SizeT _position = 0, _limit;

  public:
    Bits(const Byte* data, SizeT size) : _data(data), _limit(size * 8) {
        if (size > SIZE_MAX / 8)
            throw Invalid{};
    }
    UInt32 read(unsigned count) {
        if (count > 32 || count > _limit - _position)
            throw Invalid{};
        UInt32 value = 0;
        for (unsigned i = 0; i < count; ++i, ++_position)
            value = (value << 1) | ((_data[_position / 8] >> (7 - _position % 8)) & 1);
        return value;
    }
    void align() {
        if (_position & 7)
            read((unsigned)(8 - (_position & 7)));
    }
    SizeT position() const { return _position; }
    SizeT limit() const { return _limit; }
    void limit(SizeT value) {
        if (value < _position)
            throw Invalid{};
        _limit = value;
    }
};
class Huffman {
    std::array<UInt32, 16> _counts{}, _codes{}, _starts{};
    std::vector<UInt16> _symbols;

  public:
    void build(const Byte* levels, SizeT size) {
        _counts.fill(0);
        _symbols.clear();
        for (SizeT i = 0; i < size; ++i) {
            if (levels[i] > 15)
                throw Invalid{};
            if (levels[i])
                ++_counts[levels[i]];
        }
        UInt32 code = 0, start = 0;
        for (unsigned length = 1; length <= 15; ++length) {
            code = (code + _counts[length - 1]) << 1;
            if (code + _counts[length] > (1u << length))
                throw Invalid{};
            _codes[length] = code;
            _starts[length] = start;
            start += _counts[length];
            for (SizeT i = 0; i < size; ++i)
                if (levels[i] == length)
                    _symbols.push_back((UInt16)i);
        }
    }
    UInt32 decode(Bits& bits) const {
        UInt32 value = 0;
        for (unsigned length = 1; length <= 15; ++length) {
            value = (value << 1) | bits.read(1);
            if (value >= _codes[length] && value - _codes[length] < _counts[length])
                return _symbols[_starts[length] + value - _codes[length]];
        }
        throw Invalid{};
    }
};
inline void levelTable(Bits& bits, Byte* lengths) {
    for (unsigned i = 0; i < 20;) {
        UInt32 length = bits.read(4);
        if (length == 15) {
            UInt32 zeros = bits.read(4);
            if (zeros) {
                zeros += 2;
                if (zeros > 20 - i)
                    throw Invalid{};
                while (zeros--)
                    lengths[i++] = 0;
                continue;
            }
        }
        lengths[i++] = (Byte)length;
    }
}
inline unsigned repeatCount(Bits& bits, UInt32 symbol) {
    unsigned extra = (symbol & 1) * 4;
    return extra * 2 + 3 + bits.read(extra + 3);
}
} // namespace lib7z::codec::rar
#endif
