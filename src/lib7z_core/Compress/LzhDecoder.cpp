// LHA static-Huffman LH4-LH7. MSB bits, bounded canonical tables and exact output.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"

#include <algorithm>
#include <array>

namespace lib7z::codec {
namespace {
class Bits {
    const std::vector<Byte>& _data;
    SizeT _position = 0;

  public:
    bool valid = true;
    explicit Bits(const std::vector<Byte>& data) : _data(data) {}
    UInt32 read(unsigned count) {
        if (count > 24 || _position > _data.size() * 8 || count > _data.size() * 8 - _position) {
            valid = false;
            return 0;
        }
        UInt32 value = 0;
        for (unsigned i = 0; i < count; ++i, ++_position)
            value = (value << 1) | ((_data[_position / 8] >> (7 - _position % 8)) & 1);
        return value;
    }
    bool finish() {
        const unsigned remaining = unsigned((8 - _position % 8) % 8);
        if (read(remaining) != 0)
            return false;
        return valid && _position == _data.size() * 8;
    }
};
class Huffman {
    std::array<UInt32, 17> _count{}, _first{}, _offset{};
    std::array<UInt32, 510> _symbols{};
    Int32 _constant = -1;

  public:
    bool constant(unsigned symbol, unsigned count) {
        _constant = (Int32)symbol;
        return symbol < count;
    }
    bool build(const Byte* lens, unsigned count) {
        _constant = -1;
        _count.fill(0);
        for (unsigned i = 0; i < count; ++i) {
            if (lens[i] > 16)
                return false;
            if (lens[i])
                ++_count[lens[i]];
        }
        UInt32 code = 0, offset = 0;
        for (unsigned length = 1; length <= 16; ++length) {
            code = (code + _count[length - 1]) << 1;
            if (code + _count[length] > (1u << length))
                return false;
            _first[length] = code;
            _offset[length] = offset;
            offset += _count[length];
        }
        if (code + _count[16] != (1u << 16))
            return false;
        auto next = _offset;
        for (unsigned i = 0; i < count; ++i)
            if (lens[i])
                _symbols[next[lens[i]]++] = i;
        return true;
    }
    UInt32 decode(Bits& bits) const {
        if (_constant >= 0)
            return (UInt32)_constant;
        UInt32 code = 0;
        for (unsigned length = 1; length <= 16; ++length) {
            code = (code << 1) | bits.read(1);
            if (!bits.valid)
                return UINT32_MAX;
            if (code >= _first[length] && code - _first[length] < _count[length])
                return _symbols[_offset[length] + code - _first[length]];
        }
        return UINT32_MAX;
    }
};
class LzhDecoder : public ICoder {
    UInt32 _dictionary = 1 << 16;
    static bool readTP(Bits& bits, Huffman& table, unsigned symbols, unsigned width, bool special) {
        unsigned n = bits.read(width);
        if (!n)
            return bits.valid && table.constant(bits.read(width), symbols) && bits.valid;
        if (n > symbols)
            return false;
        Byte lens[26]{};
        unsigned i = 0;
        while (i < n) {
            unsigned length = bits.read(3);
            if (length == 7)
                while (bits.read(1)) {
                    if (++length > 16)
                        return false;
                }
            if (!bits.valid)
                return false;
            lens[i++] = (Byte)length;
            if (special && i == 3)
                i += bits.read(2);
            if (i > n)
                return false;
        }
        return bits.valid && table.build(lens, symbols);
    }
    static bool readC(Bits& bits, const Huffman& auxiliary, Huffman& table) {
        unsigned n = bits.read(9);
        if (!n)
            return table.constant(bits.read(9), 510) && bits.valid;
        if (n > 510)
            return false;
        Byte lens[510]{};
        unsigned i = 0;
        while (i < n) {
            unsigned c = auxiliary.decode(bits);
            if (c > 18 || !bits.valid)
                return false;
            if (c <= 2) {
                unsigned zeros = c == 0 ? 1 : c == 1 ? bits.read(4) + 3 : bits.read(9) + 20;
                if (zeros > n - i)
                    return false;
                i += zeros;
            } else
                lens[i++] = (Byte)(c - 2);
        }
        return bits.valid && table.build(lens, 510);
    }

  public:
    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (!data || (size != 2 && size != 4))
            return ErrorCode::InvalidArg;
        UInt32 dictionary = size == 4 ? GetUi32(data) : GetUi16(data);
        // EFI/Tiano use the same static-Huffman stream with a 512 KiB dictionary.
        if (dictionary < 4096 || dictionary > (1u << 19) || ((dictionary & (dictionary - 1)) && dictionary != 26624))
            return ErrorCode::InvalidArg;
        _dictionary = dictionary;
        return {};
    }
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64> inputSize,
              std::optional<UInt64> outputSize, IProgress* progress) -> VoidResult override {
        if (!outputSize)
            return ErrorCode::InvalidArg;
        if (*outputSize > (256u << 20) || (inputSize && *inputSize > (256u << 20)))
            return ErrorCode::Unsupported;
        std::vector<Byte> data;
        if (inputSize) {
            data.resize((SizeT)*inputSize);
            Z7_TRY(input.readExact(data.data(), data.size()));
        } else {
            Byte bytes[65536];
            for (;;) {
                auto size = input.read(bytes, sizeof(bytes));
                if (!size)
                    return size.error();
                if (!size.value())
                    break;
                if (size.value() > sizeof(bytes) || size.value() > (256u << 20) - data.size())
                    return ErrorCode::Unsupported;
                data.insert(data.end(), bytes, bytes + size.value());
            }
        }
        Bits bits(data);
        std::vector<Byte> decoded;
        Huffman auxiliary, literal, distance;
        UInt32 block = 0;
        while (decoded.size() < *outputSize) {
            if (!block) {
                block = bits.read(16);
                if (!block || !readTP(bits, auxiliary, 19, 5, true) || !readC(bits, auxiliary, literal) ||
                    !readTP(bits, distance, 26, _dictionary <= (1u << 14) ? 4 : 5, false))
                    return ErrorCode::DataError;
                if (progress) {
                    UInt64 written = decoded.size();
                    if (!progress->onProgress(nullptr, &written))
                        return ErrorCode::ProgressAbort;
                }
            }
            --block;
            UInt32 symbol = literal.decode(bits);
            if (!bits.valid || symbol >= 510)
                return ErrorCode::DataError;
            if (symbol < 256)
                decoded.push_back((Byte)symbol);
            else {
                unsigned length = symbol - 256 + 3;
                UInt32 dist = distance.decode(bits);
                if (dist > 25 || !bits.valid)
                    return ErrorCode::DataError;
                if (dist > 1) {
                    --dist;
                    dist = (1u << dist) + bits.read(dist);
                }
                if (!bits.valid || dist >= _dictionary || dist >= decoded.size() ||
                    length > *outputSize - decoded.size())
                    return ErrorCode::DataError;
                for (unsigned i = 0; i < length; ++i)
                    decoded.push_back(decoded[decoded.size() - dist - 1]);
            }
        }
        if (block || !bits.finish())
            return ErrorCode::DataError;
        Z7_TRY(output.writeExact(decoded.data(), decoded.size()));
        return {};
    }
};
struct Register {
    Register() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30701, "LZH", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<LzhDecoder>(); }, nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
