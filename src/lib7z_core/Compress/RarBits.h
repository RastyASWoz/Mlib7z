// Shared scalar RAR bit input and canonical Huffman codes; no COM dependencies.
#ifndef LIB7Z_RAR_BITS_H
#define LIB7Z_RAR_BITS_H
#include "lib7z/codec/Coder.h"

#include <algorithm>
#include <array>
#include <vector>

namespace lib7z::codec::rar {
struct Invalid {
    ErrorCode error = ErrorCode::DataError;
};
class Bits {
    std::vector<Byte> _buffer;
    const Byte* _next;
    const Byte* _end;
    io::SequentialReader* _stream = nullptr;
    IProgress* _progress = nullptr;
    const UInt64* _written = nullptr;
    UInt64 _received = 0, _position = 0, _limit;
    UInt64 _inputLimit;
    UInt64 _bits = 0;
    unsigned _count = 0;

    bool refill() {
        if (!_stream || _received == _inputLimit / 8)
            return false;
        UInt64 used = bytesUsed();
        if (_progress && !_progress->onProgress(&used, _written))
            throw Invalid{ErrorCode::ProgressAbort};
        SizeT size = (SizeT)std::min<UInt64>(_buffer.size(), _inputLimit / 8 - _received);
        auto result = _stream->read(_buffer.data(), size);
        if (!result)
            throw Invalid{result.error()};
        _received += result.value();
        _next = _buffer.data();
        _end = _next + result.value();
        if (_next == _end)
            _stream = nullptr;
        return _next != _end;
    }

    void fill(unsigned count) {
        if (_count < count && _next != _end && _end - _next >= 4 && _count <= 32) {
            const UInt32 word =
                (UInt32(_next[0]) << 24) | (UInt32(_next[1]) << 16) | (UInt32(_next[2]) << 8) | _next[3];
            _bits = (_bits << 32) | word;
            _next += 4;
            _count += 32;
        }
        while (_count < count && (_next != _end || refill())) {
            _bits = (_bits << 8) | *_next++;
            _count += 8;
        }
    }

    static UInt64 bitSize(UInt64 size) {
        if (size > UINT64_MAX / 8)
            throw Invalid{};
        return size * 8;
    }

  public:
    Bits(const Byte* data, SizeT size)
        : _next(data), _end(size ? data + size : data), _limit(bitSize(size)), _inputLimit(_limit) {}
    Bits(io::SequentialReader& stream, std::optional<UInt64> size, IProgress* progress, const UInt64& written)
        : _buffer(256 * 1024),
          _next(_buffer.data()),
          _end(_buffer.data()),
          _stream(&stream),
          _progress(progress),
          _written(&written),
          _limit(bitSize(size.value_or(UINT64_MAX / 8))),
          _inputLimit(_limit) {}

    UInt32 peek(unsigned count) {
        if (!count)
            return 0;
        if (_count < count)
            fill(count);
        if (count <= _count && count <= _limit - _position)
            return (UInt32)(_bits >> (_count - count)) & (UInt32(-1) >> (32 - count));
        unsigned need = (unsigned)std::min<UInt64>(count, _limit - _position);
        unsigned available = std::min(need, _count);
        UInt64 mask = (UInt64(1) << available) - 1;
        UInt32 value = (UInt32)((_bits >> (_count - available)) & mask);
        return (UInt32)(UInt64(value) << (count - available));
    }
    void consume(unsigned count) {
        if (count > _count || count > _limit - _position)
            throw Invalid{};
        _count -= count;
        _position += count;
    }
    UInt32 read(unsigned count) {
        UInt32 value = peek(count);
        consume(count);
        return value;
    }
    void align() {
        if (_position & 7)
            read((unsigned)(8 - (_position & 7)));
    }
    UInt64 position() const { return _position; }
    UInt64 limit() const { return _limit; }
    UInt64 inputLimit() const { return _inputLimit; }
    UInt64 bytesUsed() const { return (_position + 7) / 8; }
    void limit(UInt64 value) {
        if (value < _position || value > _inputLimit)
            throw Invalid{};
        _limit = value;
    }
    void finish(unsigned padding) {
        limit(_inputLimit);
        align();
        while (_position != _inputLimit) {
            fill(8);
            if (_count < 8)
                break;
            if (!padding)
                throw Invalid{};
            --padding;
            consume(8);
        }
    }
};
class Huffman {
    static constexpr unsigned kLookupBits = 11;
    std::array<UInt32, 16> _counts{}, _codes{}, _starts{};
    std::array<UInt32, 16> _limits{};
    std::array<UInt16, 1 << kLookupBits> _lookup{};
    std::vector<UInt16> _symbols;

  public:
    void build(const Byte* levels, SizeT size) {
        _counts.fill(0);
        _lookup.fill(0);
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
            _limits[length] = (code + _counts[length]) << (15 - length);
            _starts[length] = start;
            start += _counts[length];
            for (SizeT i = 0; i < size; ++i)
                if (levels[i] == length)
                    _symbols.push_back((UInt16)i);
            if (length <= kLookupBits) {
                unsigned shift = kLookupBits - length;
                for (UInt32 i = 0; i < _counts[length]; ++i)
                    std::fill_n(_lookup.begin() + ((code + i) << shift), 1u << shift,
                                (UInt16)((length << 12) | _symbols[_starts[length] + i]));
            }
        }
    }
    UInt32 decode(Bits& bits) const {
        UInt32 prefix = bits.peek(15);
        UInt16 entry = _lookup[prefix >> (15 - kLookupBits)];
        if (entry) {
            bits.consume(entry >> 12);
            return entry & 0xFFF;
        }
        for (unsigned length = kLookupBits + 1; length <= 15; ++length) {
            if (prefix < _limits[length]) {
                UInt32 value = prefix >> (15 - length);
                bits.consume(length);
                return _symbols[_starts[length] + value - _codes[length]];
            }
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
