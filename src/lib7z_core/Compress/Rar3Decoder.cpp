// RAR3 LZ / PPMd and standard VM filters, modern C++ adapter.
// Algorithm reference: retained upstream Rar3Decoder / Rar3Vm (read-only).
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"
#include "Alloc.h"
#include "Ppmd7.h"
#include "Rar3Filters.h"
#include "RarBits.h"

#include <algorithm>
#include <array>

namespace lib7z::codec {
namespace {
class Rar3Decoder : public ICoder {
    bool _keep = false, _tables = false, _lz = true, _ppmError = true;
    unsigned _dictionary = 22, _escape = 2, _previousAlign = 0, _alignCount = 0;
    std::vector<Byte> _history;
    std::array<UInt32, 4> _reps{};
    UInt32 _last = 0;
    std::array<Byte, 404> _levels{};
    rar::Huffman _main, _distance, _align, _length;
    CPpmd7 _ppm{};
    rar::Bits* _input = nullptr;
    struct PpmInput {
        IByteIn vt;
        Rar3Decoder* owner;
    } _ppmInput;
    struct Program {
        UInt32 size = 0, executions = 0;
        unsigned type = 0;
    };
    std::vector<Program> _programs;
    UInt32 _lastProgram = 0;
    struct Filter {
        SizeT offset;
        UInt32 size;
        unsigned type;
        std::array<UInt32, 7> registers;
    };
    static Byte ppmRead(IByteInPtr input) {
        auto* source = reinterpret_cast<const PpmInput*>(input);
        try {
            return (Byte)source->owner->_input->read(8);
        } catch (const rar::Invalid&) {
            source->owner->_ppmError = true;
            return 0;
        }
    }
    int ppmSymbol() {
        int symbol = Ppmd7a_DecodeSymbol(&_ppm);
        if (_ppmError || symbol < 0)
            throw rar::Invalid{};
        return symbol;
    }
    void tables(rar::Bits& bits) {
        bits.align();
        if (bits.read(1)) {
            _lz = false;
            _tables = false;
            unsigned flags = bits.read(7), memory = 0;
            if (flags & 32)
                memory = bits.read(8);
            else if (_ppmError || !Ppmd7_WasAllocated(&_ppm))
                throw rar::Invalid{};
            if (flags & 64)
                _escape = bits.read(8);
            _ppm.rc.dec.Stream = &_ppmInput.vt;
            _ppmError = false;
            if (!Ppmd7a_RangeDec_Init(&_ppm.rc.dec) || _ppmError)
                throw rar::Invalid{};
            if (flags & 32) {
                unsigned order = (flags & 31) + 1;
                if (order > 16)
                    order = 16 + (order - 16) * 3;
                if (order == 1)
                    throw rar::Invalid{};
                if (!Ppmd7_Alloc(&_ppm, (memory + 1) << 20, &g_Alloc))
                    throw rar::Invalid{ErrorCode::OutOfMemory};
                Ppmd7_Init(&_ppm, order);
            }
            return;
        }
        _lz = true;
        _previousAlign = 0;
        _alignCount = 0;
        if (!bits.read(1))
            _levels.fill(0);
        Byte lengths[20];
        rar::levelTable(bits, lengths);
        rar::Huffman decoder;
        decoder.build(lengths, 20);
        std::array<Byte, 404> next{};
        for (unsigned i = 0; i < next.size();) {
            UInt32 symbol = decoder.decode(bits);
            if (symbol < 16) {
                next[i] = (Byte)((_levels[i] + symbol) & 15);
                ++i;
            } else {
                UInt32 count = rar::repeatCount(bits, symbol);
                Byte value = 0;
                if (symbol < 18) {
                    if (!i)
                        throw rar::Invalid{};
                    value = next[i - 1];
                }
                if (count > next.size() - i)
                    count = (UInt32)next.size() - i;
                while (count--)
                    next[i++] = value;
            }
        }
        _levels = next;
        _main.build(next.data(), 299);
        _distance.build(next.data() + 299, 60);
        _align.build(next.data() + 359, 17);
        _length.build(next.data() + 376, 28);
        _tables = true;
    }
    static UInt32 encodedInteger(rar::Bits& bits) {
        unsigned type = bits.read(2);
        UInt32 value = bits.read(4u << type);
        if (type == 1 && value < 16)
            value = 0xFFFFFF00 | (value << 4) | bits.read(4);
        return value;
    }
    void filter(rar::Bits& bits, bool ppm, SizeT position, std::vector<Filter>& filters) {
        auto byte = [&]() { return ppm ? (UInt32)ppmSymbol() : bits.read(8); };
        UInt32 flags = byte(), size = (flags & 7) + 1;
        if (size == 7)
            size = byte() + 7;
        else if (size == 8) {
            size = byte() << 8;
            size |= byte();
        }
        if (size > 65536)
            throw rar::Invalid{};
        std::vector<Byte> data;
        for (UInt32 i = 0; i < size; ++i)
            data.push_back((Byte)byte());
        rar::Bits program(data.data(), data.size());
        UInt32 index = _lastProgram;
        if (flags & 128) {
            index = encodedInteger(program);
            if (!index) {
                _programs.clear();
                index = 0;
            } else
                --index;
        }
        if (index > _programs.size() || index > 8192)
            throw rar::Invalid{};
        _lastProgram = index;
        bool fresh = index == _programs.size();
        if (fresh)
            _programs.emplace_back();
        else
            ++_programs[index].executions;
        auto& definition = _programs[index];
        Filter entry{};
        UInt32 offset = encodedInteger(program);
        if (flags & 64)
            offset += 258;
        if (offset > SIZE_MAX - position)
            throw rar::Invalid{};
        entry.offset = position + offset;
        if (flags & 32)
            definition.size = encodedInteger(program);
        entry.size = definition.size;
        entry.registers[3] = 0x3C000;
        entry.registers[4] = entry.size;
        entry.registers[5] = definition.executions;
        if (flags & 16) {
            UInt32 mask = program.read(7);
            for (unsigned i = 0; i < 7; ++i)
                if (mask & (1u << i))
                    entry.registers[i] = encodedInteger(program);
        }
        if (fresh) {
            UInt32 length = encodedInteger(program);
            if (!length || length >= 65536)
                throw rar::Invalid{};
            std::vector<Byte> code;
            Byte checksum = 0;
            for (UInt32 i = 0; i < length; ++i) {
                Byte value = (Byte)program.read(8);
                checksum ^= value;
                code.push_back(value);
            }
            if (checksum)
                throw rar::Invalid{};
            const UInt32 sizes[] = {53, 57, 120, 29, 149, 216};
            const UInt32 crcs[] = {0xAD576887, 0x3CD7E57E, 0x3769893F, 0x0E06077D, 0x1C2C5DC8, 0xBC85E701};
            unsigned type = 6;
            UInt32 crc = CrcCalc(code.data(), code.size());
            for (unsigned i = 0; i < 6; ++i)
                if (length == sizes[i] && crc == crcs[i])
                    type = i;
            if (type == 6)
                throw rar::Invalid{ErrorCode::Unsupported};
            definition.type = type;
        }
        if (flags & 8) {
            UInt32 count = encodedInteger(program);
            if (count > 8192)
                throw rar::Invalid{};
            for (UInt32 i = 0; i < count; ++i)
                program.read(8);
        }
        entry.type = definition.type;
        if (filters.size() >= 8192)
            throw rar::Invalid{};
        filters.push_back(entry);
    }
    static UInt32 length(rar::Bits& bits, UInt32 slot, UInt32 minimum) {
        if (slot < 8)
            return minimum + slot;
        unsigned count = (slot >> 2) - 1;
        return minimum + ((4 + (slot & 3)) << count) + bits.read(count);
    }

  public:
    Rar3Decoder() {
        Ppmd7_Construct(&_ppm);
        _ppmInput.vt.Read = ppmRead;
        _ppmInput.owner = this;
    }
    ~Rar3Decoder() override { Ppmd7_Free(&_ppm, &g_Alloc); }
    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (!size || data[0] < 16 || data[0] > 22)
            return ErrorCode::Unsupported;
        _dictionary = data[0];
        return {};
    }
    auto setProperties(const CoderProperty* properties, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; ++i)
            if (properties[i].id == CoderPropID::KeepHistory) {
                auto value = std::get_if<bool>(&properties[i].value);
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
            _levels.fill(0);
            _tables = false;
            _escape = 2;
            _ppmError = true;
            _programs.clear();
            _lastProgram = 0;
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
        std::vector<Byte> window = _history;
        SizeT start = window.size();
        std::vector<Filter> filters;
        auto put = [&](Byte value) {
            if (window.size() - start >= *expected)
                throw rar::Invalid{};
            window.push_back(value);
        };
        auto copy = [&](UInt32 distance, UInt32 count) {
            if (!distance || distance > window.size() || distance > (1u << 22) ||
                count > *expected - (window.size() - start))
                throw rar::Invalid{};
            for (UInt32 i = 0; i < count; ++i)
                window.push_back(window[window.size() - distance]);
        };
        try {
            rar::Bits bits(encoded.data(), encoded.size());
            _input = &bits;
            if (!_tables)
                tables(bits);
            bool finished = false;
            const unsigned direct[60] = {0,  0,  0,  0,  1,  1,  2,  2,  3,  3,  4,  4,  5,  5,  6,
                                         6,  7,  7,  8,  8,  9,  9,  10, 10, 11, 11, 12, 12, 13, 13,
                                         14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
                                         16, 16, 16, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18};
            UInt32 distances[60], base = 0;
            for (unsigned i = 0; i < 60; ++i) {
                distances[i] = base;
                base += 1u << direct[i];
            }
            while (!finished) {
                if (!_lz) {
                    int value = ppmSymbol();
                    if ((unsigned)value == _escape) {
                        int next = ppmSymbol();
                        if (next == 0) {
                            tables(bits);
                            continue;
                        }
                        if (next == 2) {
                            finished = true;
                            continue;
                        }
                        if (next == 3) {
                            filter(bits, true, window.size() - start, filters);
                            continue;
                        }
                        if (next == 4 || next == 5) {
                            UInt32 distance = 0, count = 4;
                            if (next == 4) {
                                for (unsigned i = 0; i < 3; ++i)
                                    distance = (distance << 8) | (UInt32)ppmSymbol();
                                ++distance;
                                count += 28;
                            }
                            count += (UInt32)ppmSymbol();
                            copy(distance + 1, count);
                            continue;
                        }
                    }
                    put((Byte)value);
                    continue;
                }
                UInt32 symbol = _main.decode(bits);
                if (symbol < 256) {
                    put((Byte)symbol);
                    continue;
                }
                if (symbol == 256) {
                    if (!bits.read(1)) {
                        _tables = !bits.read(1);
                        finished = true;
                    } else
                        tables(bits);
                    continue;
                }
                if (symbol == 257) {
                    filter(bits, false, window.size() - start, filters);
                    continue;
                }
                UInt32 count = _last, distance = _reps[0];
                if (symbol == 258) {
                    if (!count)
                        throw rar::Invalid{};
                } else if (symbol < 263) {
                    unsigned index = symbol - 259;
                    distance = _reps[index];
                    for (unsigned i = index; i > 0; --i)
                        _reps[i] = _reps[i - 1];
                    _reps[0] = distance;
                    count = length(bits, _length.decode(bits), 2);
                } else {
                    _reps[3] = _reps[2];
                    _reps[2] = _reps[1];
                    _reps[1] = _reps[0];
                    if (symbol < 271) {
                        const UInt32 starts[] = {0, 4, 8, 16, 32, 64, 128, 192};
                        const unsigned extras[] = {2, 2, 3, 4, 5, 6, 6, 6};
                        unsigned slot = symbol - 263;
                        distance = starts[slot] + bits.read(extras[slot]);
                        count = 2;
                    } else {
                        count = length(bits, symbol - 271, 3);
                        UInt32 slot = _distance.decode(bits);
                        distance = distances[slot];
                        unsigned extra = direct[slot];
                        if (slot >= 10) {
                            distance += bits.read(extra - 4) << 4;
                            if (_alignCount) {
                                --_alignCount;
                                distance += _previousAlign;
                            } else {
                                UInt32 aligned = _align.decode(bits);
                                if (aligned < 16) {
                                    _previousAlign = aligned;
                                    distance += aligned;
                                } else {
                                    _alignCount = 15;
                                    distance += _previousAlign;
                                }
                            }
                        } else
                            distance += bits.read(extra);
                        count += (distance > 0x2000 - 2) + (distance > 0x40000 - 2);
                    }
                    _reps[0] = distance;
                }
                _last = count;
                copy(distance + 1, count);
            }
            if (window.size() - start != *expected)
                throw rar::Invalid{};
            std::vector<Byte> decoded(window.begin() + start, window.end());
            for (const auto& entry : filters) {
                if (entry.offset > decoded.size() || entry.size > decoded.size() - entry.offset ||
                    entry.size >= 0x3C000)
                    throw rar::Invalid{};
                std::vector<Byte> memory((SizeT)entry.size * 2 + 32);
                std::copy_n(decoded.data() + entry.offset, entry.size, memory.data());
                Byte* data = memory.data();
                UInt32 size = entry.size;
                bool separate = false;
                switch (entry.type) {
                case 0:
                case 1:
                    rar3::E8E9Decode(data, size, (UInt32)entry.offset, entry.type == 1);
                    break;
                case 2:
                    rar3::ItaniumDecode(data, size, (UInt32)entry.offset);
                    break;
                case 3:
                    if (!entry.registers[0] || entry.registers[0] > 1024 || size >= 0x1E000)
                        throw rar::Invalid{};
                    rar3::DeltaDecode(data, size, entry.registers[0]);
                    separate = true;
                    break;
                case 4:
                    if (size < 3 || size >= 0x1E000 || entry.registers[0] < 3 || entry.registers[0] - 3 > size ||
                        entry.registers[1] > 2)
                        throw rar::Invalid{};
                    rar3::RgbDecode(data, size, entry.registers[0], entry.registers[1]);
                    separate = true;
                    break;
                case 5:
                    if (size >= 0x1E000 || !entry.registers[0] || entry.registers[0] > 128)
                        throw rar::Invalid{};
                    rar3::AudioDecode(data, size, entry.registers[0]);
                    separate = true;
                    break;
                default:
                    throw rar::Invalid{ErrorCode::Unsupported};
                }
                std::copy_n(data + (separate ? size : 0), size, decoded.data() + entry.offset);
            }
            SizeT keep = std::min<SizeT>(window.size(), 1u << 22);
            _history.assign(window.end() - keep, window.end());
            return output.writeExact(decoded.data(), decoded.size());
        } catch (const rar::Invalid& error) {
            _tables = false;
            _history.clear();
            _ppmError = true;
            return error.error;
        }
    }
};
struct Registration {
    Registration() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40301, "RAR3", 1, 1, false, false, true}, [] { return std::make_unique<Rar3Decoder>(); },
            nullptr);
    }
} registration;
} // namespace
} // namespace lib7z::codec
