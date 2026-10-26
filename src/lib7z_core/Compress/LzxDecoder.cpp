// LZX framing and canonical Huffman decoder for Cabinet/WIM containers.
// Format behavior follows the retained 7-Zip algorithm reference; no COM API.
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"

#include <algorithm>
#include <array>
#include <vector>

namespace lib7z::codec {
namespace {
struct InvalidLzx {};

class LzxBits {
    const std::vector<Byte>& _input;
    SizeT _position = 0;
    UInt64 _cache = 0;
    unsigned _bits = 0;

  public:
    explicit LzxBits(const std::vector<Byte>& input) : _input(input) {}
    UInt32 read(unsigned count) {
        if (!count)
            return 0;
        while (_bits < count) {
            if (_input.size() - _position < 2)
                throw InvalidLzx{};
            _cache = (_cache << 16) | GetUi16(_input.data() + _position);
            _position += 2;
            _bits += 16;
        }
        _bits -= count;
        UInt32 value = (UInt32)(_cache >> _bits);
        _cache &= (UInt64(1) << _bits) - 1;
        return value;
    }
    void uncompressedAlignment() {
        // LZX discards 1..16 zero bits, including a complete alignment word
        // when the preceding fields ended exactly on a word boundary.
        if (!_bits) {
            if (read(16))
                throw InvalidLzx{};
        }
        if (_cache)
            throw InvalidLzx{};
        _cache = 0;
        _bits = 0;
    }
    Byte byte() {
        if (_bits || _position == _input.size())
            throw InvalidLzx{};
        return _input[_position++];
    }
    UInt32 little32() {
        if (_bits || _input.size() - _position < 4)
            throw InvalidLzx{};
        UInt32 value = GetUi32(_input.data() + _position);
        _position += 4;
        return value;
    }
    SizeT remaining() const { return _input.size() - _position; }
    bool finished() const { return _position == _input.size() && !_cache; }
};

class LzxHuffman {
    std::array<UInt32, 17> _counts{}, _codes{}, _starts{};
    std::vector<UInt16> _symbols;

  public:
    void build(const Byte* levels, SizeT size) {
        _counts.fill(0);
        _symbols.clear();
        for (SizeT i = 0; i < size; ++i) {
            if (levels[i] > 16)
                throw InvalidLzx{};
            if (levels[i])
                ++_counts[levels[i]];
        }
        UInt32 code = 0, start = 0;
        for (unsigned length = 1; length <= 16; ++length) {
            code = (code + _counts[length - 1]) << 1;
            if (code + _counts[length] > (UInt32(1) << length))
                throw InvalidLzx{};
            _codes[length] = code;
            _starts[length] = start;
            start += _counts[length];
            for (SizeT symbol = 0; symbol < size; ++symbol)
                if (levels[symbol] == length)
                    _symbols.push_back((UInt16)symbol);
        }
    }
    UInt32 decode(LzxBits& bits) const {
        UInt32 code = 0;
        for (unsigned length = 1; length <= 16; ++length) {
            code = (code << 1) | bits.read(1);
            if (code >= _codes[length] && code - _codes[length] < _counts[length])
                return _symbols[_starts[length] + code - _codes[length]];
        }
        throw InvalidLzx{};
    }
};

class LzxDecoder : public ICoder {
    unsigned _dictionaryBits = 15, _slots = 30;
    bool _keepHistory = false, _wim = false, _initialized = false, _first = true;
    bool _raw = false, _skipPadding = false, _aligned = false;
    UInt32 _remaining = 0, _translation = 0;
    UInt64 _produced = 0;
    std::vector<Byte> _window, _mainLevels, _lengthLevels;
    std::array<UInt32, 3> _reps{{1, 1, 1}};
    std::array<UInt32, 50> _base{};
    std::array<Byte, 50> _extra{};
    LzxHuffman _main, _length, _align;

    void reset() {
        _window.assign(SizeT(1) << _dictionaryBits, 0);
        _slots = _dictionaryBits < 20 ? _dictionaryBits * 2 : (_dictionaryBits == 20 ? 42 : 50);
        _mainLevels.assign(256 + _slots * 8, 0);
        _lengthLevels.assign(249, 0);
        _reps = {{1, 1, 1}};
        _remaining = 0;
        _produced = 0;
        _raw = false;
        _skipPadding = false;
        _first = true;
        _initialized = true;
        _translation = _wim ? 12000000 : 0;
        for (unsigned i = 0; i < 50; ++i) {
            _extra[i] = (Byte)(i < 4 ? 0 : std::min((i / 2) - 1, 17u));
            _base[i] = i ? _base[i - 1] + (UInt32(1) << _extra[i - 1]) : 0;
        }
    }
    void levels(LzxBits& bits, std::vector<Byte>& values, SizeT first, SizeT end) {
        Byte lengths[20];
        for (auto& value : lengths)
            value = (Byte)bits.read(4);
        LzxHuffman pre;
        pre.build(lengths, 20);
        for (SizeT i = first; i < end;) {
            UInt32 symbol = pre.decode(bits);
            if (symbol < 17)
                values[i] = (Byte)((values[i] + 17 - symbol) % 17), ++i;
            else {
                UInt32 count;
                Byte value = 0;
                if (symbol == 17)
                    count = bits.read(4) + 4;
                else if (symbol == 18)
                    count = bits.read(5) + 20;
                else if (symbol == 19) {
                    count = bits.read(1) + 4;
                    UInt32 delta = pre.decode(bits);
                    if (delta >= 17)
                        throw InvalidLzx{};
                    value = (Byte)((values[i] + 17 - delta) % 17);
                } else
                    throw InvalidLzx{};
                if (count > end - i)
                    throw InvalidLzx{};
                std::fill(values.begin() + i, values.begin() + i + count, value);
                i += count;
            }
        }
    }
    void block(LzxBits& bits) {
        if (_skipPadding) {
            if (bits.byte())
                throw InvalidLzx{};
            _skipPadding = false;
        }
        UInt32 type = bits.read(3);
        if (type < 1 || type > 3)
            throw InvalidLzx{};
        _remaining = 32768;
        if (!_wim || !bits.read(1)) {
            _remaining = bits.read(16);
            if (!_wim || _dictionaryBits >= 16)
                _remaining = (_remaining << 8) | bits.read(8);
        }
        if (!_remaining)
            throw InvalidLzx{};
        _raw = type == 3;
        _aligned = type == 2;
        if (_raw) {
            _skipPadding = (_remaining & 1) != 0;
            bits.uncompressedAlignment();
            for (auto& value : _reps) {
                value = bits.little32();
                if (!value || value > _window.size() - 3)
                    throw InvalidLzx{};
            }
            return;
        }
        if (_aligned) {
            Byte lengths[8];
            for (auto& value : lengths)
                value = (Byte)bits.read(3);
            _align.build(lengths, 8);
        }
        levels(bits, _mainLevels, 0, 256);
        levels(bits, _mainLevels, 256, _mainLevels.size());
        _main.build(_mainLevels.data(), _mainLevels.size());
        levels(bits, _lengthLevels, 0, _lengthLevels.size());
        _length.build(_lengthLevels.data(), _lengthLevels.size());
    }
    void emit(Byte value, std::vector<Byte>& output) {
        _window[(SizeT)_produced & (_window.size() - 1)] = value;
        ++_produced;
        --_remaining;
        output.push_back(value);
    }

  public:
    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        unsigned bits = size ? data[0] : 15;
        if (bits < 15 || bits > 21)
            return ErrorCode::InvalidArg;
        _dictionaryBits = bits;
        _initialized = false;
        return {};
    }
    auto setProperties(const CoderProperty* properties, SizeT size) -> VoidResult override {
        for (SizeT i = 0; i < size; ++i) {
            if (properties[i].id == CoderPropID::KeepHistory) {
                auto value = std::get_if<bool>(&properties[i].value);
                if (!value)
                    return ErrorCode::InvalidArg;
                _keepHistory = *value;
            } else if (properties[i].id == CoderPropID::WimMode) {
                auto value = std::get_if<bool>(&properties[i].value);
                if (!value)
                    return ErrorCode::InvalidArg;
                if (_wim != *value)
                    _initialized = false;
                _wim = *value;
            }
        }
        return {};
    }
    auto code(io::SequentialReader& input, io::SequentialWriter& output, std::optional<UInt64>,
              std::optional<UInt64> size, IProgress* progress) -> VoidResult override {
        if (!size || *size > SIZE_MAX)
            return ErrorCode::InvalidArg;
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
        if (!_keepHistory || !_initialized)
            reset();
        UInt64 start = _produced;
        std::vector<Byte> decoded;
        decoded.reserve((SizeT)*size);
        try {
            LzxBits bits(encoded);
            if (_first) {
                if (!_wim && bits.read(1)) {
                    UInt32 high = bits.read(16);
                    _translation = (high << 16) | bits.read(16);
                }
                _first = false;
            }
            while (decoded.size() < *size) {
                if (!_remaining)
                    block(bits);
                if (_raw)
                    emit(bits.byte(), decoded);
                else {
                    UInt32 symbol = _main.decode(bits);
                    if (symbol < 256)
                        emit((Byte)symbol, decoded);
                    else {
                        symbol -= 256;
                        UInt32 length = (symbol & 7) + 2, slot = symbol >> 3;
                        if (slot >= _slots)
                            throw InvalidLzx{};
                        if (length == 9)
                            length += _length.decode(bits);
                        UInt32 distance;
                        if (slot < 3) {
                            distance = _reps[slot];
                            _reps[slot] = _reps[0];
                            _reps[0] = distance;
                        } else {
                            distance = _base[slot] - 2;
                            unsigned extra = _extra[slot];
                            if (_aligned && extra >= 3) {
                                UInt32 high = bits.read(extra - 3);
                                distance += (high << 3) + _align.decode(bits);
                            } else
                                distance += bits.read(extra);
                            _reps[2] = _reps[1];
                            _reps[1] = _reps[0];
                            _reps[0] = distance;
                        }
                        if (!distance || distance > std::min<UInt64>(_produced, _window.size()) ||
                            length > _remaining || length > *size - decoded.size())
                            throw InvalidLzx{};
                        for (UInt32 i = 0; i < length; ++i)
                            emit(_window[(SizeT)(_produced - distance) & (_window.size() - 1)], decoded);
                    }
                }
            }
            if (_raw && !_remaining && _skipPadding && bits.remaining() == 1) {
                if (bits.byte())
                    throw InvalidLzx{};
                _skipPadding = false;
            }
            if (!bits.finished())
                throw InvalidLzx{};
        } catch (const InvalidLzx&) {
            _initialized = false;
            return ErrorCode::DataError;
        }
        // Intel E8 postprocessing is applied to returned data, never the history.
        if (_translation && start < (UInt64(1) << 30) && decoded.size() > 10) {
            for (SizeT i = 0; i < decoded.size() - 10; ++i)
                if (decoded[i] == 0xE8) {
                    Int32 absolute = (Int32)GetUi32(decoded.data() + i + 1);
                    Int32 position = (Int32)(start + i);
                    if (absolute >= -position && absolute < (Int32)_translation) {
                        Int32 relative = absolute >= 0 ? absolute - position : absolute + (Int32)_translation;
                        SetUi32(decoded.data() + i + 1, (UInt32)relative);
                    }
                    i += 4;
                }
        }
        Z7_TRY(output.writeExact(decoded.data(), decoded.size()));
        if (progress) {
            UInt64 consumed = encoded.size();
            if (!progress->onProgress(&consumed, &*size))
                return ErrorCode::ProgressAbort;
        }
        return {};
    }
};
struct LzxRegistration {
    LzxRegistration() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40205, "LZX", 1, 1, false, false, true}, [] { return std::make_unique<LzxDecoder>(); },
            nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
