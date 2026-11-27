// Deflate / Deflate64 streaming decoder (RFC 1951).
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "C/CpuArch.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

constexpr unsigned kHuffBits = 15;
constexpr unsigned kMaxLitLen = 288;
constexpr unsigned kMaxDist = 32;
constexpr unsigned kValueShift = 12;
constexpr UInt32 kLiteral = 0x10, kMatch = 0x20, kEob = 0x30;
constexpr UInt32 kSubtable = 0x40, kDistance = 0x50, kTypeMask = 0x70;
constexpr SizeT kInputSize = 256 * 1024;
constexpr SizeT kHistorySize = 65536;
constexpr SizeT kOutputSize = 256 * 1024;

constexpr UInt32 kLenStart[29] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
    35,43,51,59,67,83,99,115,131,163,195,227,258
};
constexpr Byte kLenBits[29] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
};
constexpr Byte kDistBits[32] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14
};
constexpr Byte kClOrder[19] = {
    16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
};

enum class TableKind { LitLen, Distance, CodeLen };

UInt32 packSymbol(unsigned sym, unsigned len, TableKind kind, bool d64) {
    if (kind == TableKind::CodeLen) return (sym << kValueShift) | kLiteral | len;
    if (kind == TableKind::Distance) {
        if (!d64 && sym >= 30) return 0;
        const UInt32 base = sym < 4 ? sym + 1 : ((2u | (sym & 1)) << ((sym - 2) >> 1)) + 1;
        return (base << kValueShift) | (UInt32(kDistBits[sym]) << 7) | kDistance | len;
    }
    if (sym < 256) return (sym << kValueShift) | kLiteral | len;
    if (sym == 256) return kEob | len;
    if (sym > 285) return 0;
    const unsigned index = sym - 257;
    const UInt32 base = d64 && sym == 285 ? 3 : kLenStart[index];
    const unsigned extra = d64 && sym == 285 ? 16 : kLenBits[index];
    return (base << kValueShift) | (extra << 7) | kMatch | len;
}

// The low nibble holds the complete code length. Subtables use it for their
// suffix width; their upper bits hold an offset into the same flat allocation.
template<unsigned RootBits, unsigned MaxSymbols, unsigned MaxBits = kHuffBits>
class HuffTable {
    std::vector<UInt32> _entries;
public:
    bool build(const Byte* lens, unsigned numSym, TableKind kind, bool d64) {
        if (numSym > MaxSymbols) return false;
        unsigned counts[MaxBits + 1] = {};
        unsigned used = 0, longest = 0;
        for (unsigned i = 0; i < numSym; ++i) {
            if (lens[i] > MaxBits) return false;
            if (lens[i]) { ++counts[lens[i]]; ++used; longest = std::max(longest, unsigned(lens[i])); }
        }
        unsigned left = 1;
        UInt32 next[MaxBits + 1] = {};
        UInt32 code = 0;
        for (unsigned bits = 1; bits <= MaxBits; ++bits) {
            left <<= 1;
            if (counts[bits] > left) return false;
            left -= counts[bits];
            code = (code + (bits == 1 ? 0 : counts[bits - 1])) << 1;
            next[bits] = code;
        }
        // RFC 1951 permits a single one-bit LZ symbol and an unused distance
        // alphabet. Code-length alphabets must always be complete.
        if (left && !(kind != TableKind::CodeLen &&
                      ((used == 1 && longest == 1) || (kind == TableKind::Distance && !used)))) return false;
        std::array<UInt32, MaxSymbols> reversed{};
        std::array<Byte, 1u << RootBits> widths{};
        for (unsigned sym = 0; sym < numSym; ++sym) {
            const unsigned len = lens[sym];
            if (!len) continue;
            UInt32 value = next[len]++, rev = 0;
            for (unsigned i = 0; i < len; ++i) { rev = (rev << 1) | (value & 1); value >>= 1; }
            reversed[sym] = rev;
            if (len > RootBits) {
                auto& width = widths[rev & ((1u << RootBits) - 1)];
                width = std::max(width, static_cast<Byte>(len - RootBits));
            }
        }
        SizeT size = 1u << RootBits;
        for (Byte width : widths) if (width) size += SizeT{1} << width;
        _entries.assign(size, 0);
        UInt32 offset = 1u << RootBits;
        for (unsigned i = 0; i < widths.size(); ++i) if (widths[i]) {
            _entries[i] = (offset << kValueShift) | kSubtable | widths[i];
            offset += 1u << widths[i];
        }
        for (unsigned sym = 0; sym < numSym; ++sym) {
            const unsigned len = lens[sym];
            if (!len) continue;
            const UInt32 entry = packSymbol(sym, len, kind, d64);
            if (len <= RootBits) {
                for (UInt32 i = reversed[sym]; i < (1u << RootBits); i += 1u << len) _entries[i] = entry;
            } else {
                const UInt32 sub = _entries[reversed[sym] & ((1u << RootBits) - 1)];
                const UInt32 end = 1u << (sub & 15);
                for (UInt32 i = reversed[sym] >> RootBits; i < end; i += 1u << (len - RootBits))
                    _entries[(sub >> kValueShift) + i] = entry;
            }
        }
        return true;
    }
    UInt32 lookup(UInt64 bits) const {
        UInt32 entry = _entries[static_cast<UInt32>(bits) & ((1u << RootBits) - 1)];
        if ((entry & kTypeMask) == kSubtable)
            entry = _entries[(entry >> kValueShift) + (static_cast<UInt32>(bits >> RootBits) & ((1u << (entry & 15)) - 1))];
        return entry;
    }
    template<class Reader> UInt32 decode(Reader& reader) const {
        UInt32 entry = _entries[reader.peek(RootBits)];
        if ((entry & kTypeMask) == kSubtable) {
            const UInt32 bits = reader.peek(RootBits + (entry & 15));
            entry = _entries[(entry >> kValueShift) + ((bits >> RootBits) & ((1u << (entry & 15)) - 1))];
        }
        if (entry) reader.skip(entry & 15);
        return entry;
    }
};

void setFixedLen(Byte* ll) {
    std::memset(ll, 8, 144);
    std::memset(ll + 144, 9, 112);
    std::memset(ll + 256, 7, 24);
    std::memset(ll + 280, 8, 8);
}

// Consume only whole bytes that fit in the 64-bit register. The top byte can
// overlap the next refill; processed() subtracts every unconsumed whole byte.
inline void refillWord(UInt64& buf, unsigned& bits, const Byte*& p) {
#ifdef MY_CPU_LE
    UInt64 word;
    std::memcpy(&word, p, 8);
    buf |= word << bits;
    p += (63 - bits) >> 3;
    bits |= 56;
#else
    while (bits < 56) { buf |= UInt64(*p++) << bits; bits += 8; }
#endif
}

class BitReader {
    std::unique_ptr<Byte[]> _input = std::make_unique<Byte[]>(kInputSize + 8);
    io::SequentialReader* _stream = nullptr;
    IProgress* _progress = nullptr;
    const UInt64* _written = nullptr;
    UInt64 _limit = 0, _received = 0;
    SizeT _readSize = kInputSize;
    bool _failed = false, _eof = false;
    ErrorCode _error = ErrorCode::Ok;
public:
    const Byte* p = nullptr;
    const Byte* end = nullptr;
    UInt64 buf = 0;
    unsigned bits = 0;
    void init(io::SequentialReader& stream, UInt64 limit, IProgress* progress, const UInt64& written) {
        _stream = &stream; _limit = limit; _progress = progress; _written = &written;
        _readSize = progress ? 32768 : kInputSize;
        p = end = _input.get(); _received = buf = bits = 0;
        _failed = _eof = false; _error = ErrorCode::Ok;
    }
    void setReadSize(SizeT size) { _readSize = size; }
    bool refill() {
        if (_eof || _error != ErrorCode::Ok) return false;
        const SizeT request = static_cast<SizeT>(std::min<UInt64>(_readSize, _limit - _received));
        if (!request) return false;
        if (!reportProgress()) { _error = ErrorCode::ProgressAbort; return false; }
        auto result = _stream->read(_input.get(), request);
        if (!result) { _error = result.error(); return false; }
        p = _input.get(); end = p + result.value(); _received += result.value();
        _eof = p == end;
        return !_eof;
    }
    UInt32 peek(unsigned n) {
        if (bits < n) {
            if (end - p >= 8) refillWord(buf, bits, p);
            else while (bits < n && (p != end || refill())) { buf |= UInt64(*p++) << bits; bits += 8; }
        }
        return static_cast<UInt32>(buf) & ((1u << n) - 1);
    }
    void skip(unsigned n) {
        if (bits < n) { _failed = true; return; }
        buf >>= n; bits -= n;
    }
    UInt32 read(unsigned n) { const UInt32 value = peek(n); skip(n); return value; }
    void align() { const unsigned n = bits & 7; buf >>= n; bits -= n; }
    bool failed() const { return _failed || _error != ErrorCode::Ok; }
    ErrorCode error(ErrorCode fallback) const { return _error == ErrorCode::Ok ? fallback : _error; }
    UInt64 processed() const { return _received - static_cast<UInt64>(end - p) - bits / 8; }
    bool reportProgress() const {
        if (!_progress) return true;
        const UInt64 consumed = processed();
        return _progress->onProgress(&consumed, _written);
    }
    bool copyStored(Byte* dest, SizeT size) {
        while (size && bits >= 8) { *dest++ = static_cast<Byte>(buf); buf >>= 8; bits -= 8; --size; }
        if (!bits) buf = 0; // discard the overlapping, uncounted refill byte
        while (size) {
            if (p == end && !refill()) return false;
            const SizeT count = std::min(size, static_cast<SizeT>(end - p));
            std::memcpy(dest, p, count); dest += count; p += count; size -= count;
        }
        return true;
    }
};

// Wide copies preserve forward LZ overlap semantics. Small distances are
// expanded exactly until eight preceding bytes are available as a pattern.
inline void copyWide(Byte* dest, UInt32 distance, UInt32 length) {
    const Byte* source = dest - distance;
    Byte* const end = dest + length;
    if (distance == 1) {
        const UInt64 word = UInt64(*source) * UINT64_C(0x0101010101010101);
        do { std::memcpy(dest, &word, 8); dest += 8; } while (dest < end);
    } else {
        if (distance < 8) {
            for (unsigned i = 0; i < 8; ++i) dest[i] = source[i];
            if (length <= 8) return;
            dest += 8;
            source = dest - ((8u / distance + 1) * distance);
        }
        do { UInt64 word; std::memcpy(&word, source, 8); std::memcpy(dest, &word, 8); dest += 8; source += 8; } while (dest < end);
    }
}

class DeflateDecoder : public ICoder {
    bool _d64;
    HuffTable<10, kMaxLitLen> _litLenTab;
    HuffTable<8, kMaxDist> _distTab;
    HuffTable<7, 19, 7> _levelTab;
    Byte _litLenLens[kMaxLitLen]{};
    Byte _distLens[kMaxDist]{};
    std::unique_ptr<Byte[]> _output = std::make_unique<Byte[]>(kHistorySize + kOutputSize + 32);
    BitReader _br;
    std::vector<Byte> _preset;
    UInt64 _processed = 0, _written = 0;
    bool _final = false, _stored = false;
    UInt32 _storedSize = 0;
    unsigned _nDist = 0;
public:
    explicit DeflateDecoder(bool d64) : _d64(d64) {}
    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }
    auto processedInputSize() const -> Result<UInt64> override { return _processed; }
    auto setPresetDictionary(const Byte* data, SizeT size) -> VoidResult override {
        if (size && !data) return ErrorCode::InvalidArg;
        const SizeT count = std::min<SizeT>(size, _d64 ? 65536 : 32768);
        _preset.clear();
        if (count) _preset.assign(data + size - count, data + size);
        return {};
    }
    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream,
              std::optional<UInt64> inSize, std::optional<UInt64> outSize,
              IProgress* progress) -> VoidResult override {
        _processed = _written = 0; _final = _stored = false;
        _br.init(inStream, inSize.value_or(UINT64_MAX), progress, _written);
        const UInt64 limit = outSize.value_or(UINT64_MAX);
        const SizeT capacity = _d64 ? 65536 : 32768;
        // A progress callback retains the established early cancellation bound.
        const SizeT batch = kOutputSize;
        Byte* const base = _output.get() + kHistorySize;
        Byte* out = base;
        Byte* end = base + batch;
        SizeT history = _preset.size();
        if (history) std::memcpy(base - history, _preset.data(), history);
        UInt64 done = 0;
        auto flush = [&]() -> VoidResult {
            const SizeT count = static_cast<SizeT>(out - base);
            if (count) { Z7_TRY(outStream.writeExact(base, count)); _written += count; }
            if (!_br.reportProgress()) return ErrorCode::ProgressAbort;
            history = std::min(capacity, history + count);
            std::memmove(base - history, out - history, history);
            out = base;
            return {};
        };
        do {
            if (!readBlockHeader() || _br.failed()) return _br.error(ErrorCode::DataError);
            const SizeT blockBatch = progress && _stored ? 32768 : kOutputSize;
            _br.setReadSize(blockBatch);
            if (static_cast<SizeT>(out - base) >= blockBatch) Z7_TRY(flush());
            end = base + blockBatch;
            if (_stored) {
                if (_storedSize > limit - done) return ErrorCode::DataError;
                while (_storedSize) {
                    if (out == end) Z7_TRY(flush());
                    const SizeT count = std::min<SizeT>(_storedSize, static_cast<SizeT>(end - out));
                    if (!_br.copyStored(out, count)) return _br.error(ErrorCode::UnexpectedEnd);
                    out += count; done += count; _storedSize -= static_cast<UInt32>(count);
                }
                continue;
            }
            bool blockEnd = false;
            while (!blockEnd) {
                // No stream calls or member-state updates in the hot loop.
                UInt64 buf = _br.buf;
                unsigned bits = _br.bits;
                const Byte* next = _br.p;
                Byte* dest = out;
                const SizeT room = static_cast<SizeT>(std::min<UInt64>(end - out, limit - done));
                Byte* const fastEnd = dest + (room >= 280 ? room - 280 : 0);
                while (_br.end - next >= 16 && dest < fastEnd) {
                    refillWord(buf, bits, next);
                    UInt32 entry = _litLenTab.lookup(buf);
                    const UInt32 type = entry & kTypeMask;
                    if (type == kLiteral) {
                        buf >>= entry & 15; bits -= entry & 15;
                        *dest++ = static_cast<Byte>(entry >> kValueShift);
                        continue;
                    }
                    if (type == kEob) { buf >>= entry & 15; bits -= entry & 15; blockEnd = true; break; }
                    // Deflate64's 16-bit extended length is handled by the exact
                    // loop, including matches larger than an output batch.
                    if (type != kMatch || ((entry >> 7) & 31) == 16) break;
                    const UInt64 savedBuf = buf;
                    const unsigned savedBits = bits;
                    buf >>= entry & 15; bits -= entry & 15;
                    unsigned extra = (entry >> 7) & 31;
                    const UInt32 length = (entry >> kValueShift) + (static_cast<UInt32>(buf) & ((1u << extra) - 1));
                    buf >>= extra; bits -= extra;
                    entry = _distTab.lookup(buf);
                    if (!entry) { buf = savedBuf; bits = savedBits; break; }
                    buf >>= entry & 15; bits -= entry & 15;
                    extra = (entry >> 7) & 31;
                    const UInt32 distance = (entry >> kValueShift) + (static_cast<UInt32>(buf) & ((1u << extra) - 1));
                    buf >>= extra; bits -= extra;
                    if (distance > capacity || distance > history + static_cast<SizeT>(dest - base)) {
                        buf = savedBuf; bits = savedBits; break;
                    }
                    copyWide(dest, distance, length);
                    dest += length;
                }
                _br.buf = buf; _br.bits = bits; _br.p = next;
                done += static_cast<UInt64>(dest - out); out = dest;
                if (blockEnd) break;
                const UInt32 entry = _litLenTab.decode(_br);
                if (!entry) return _br.error(ErrorCode::DataError);
                if (_br.failed()) return _br.error(ErrorCode::UnexpectedEnd);
                const UInt32 type = entry & kTypeMask;
                if (type == kEob) break;
                if (type == kLiteral) {
                    if (done == limit) return ErrorCode::DataError;
                    if (out == end) Z7_TRY(flush());
                    *out++ = static_cast<Byte>(entry >> kValueShift); ++done;
                    continue;
                }
                if (type != kMatch) return ErrorCode::DataError;
                UInt32 length = (entry >> kValueShift) + _br.read((entry >> 7) & 31);
                const UInt32 distEntry = _distTab.decode(_br);
                if (!distEntry) return _br.error(ErrorCode::DataError);
                const UInt32 distance = (distEntry >> kValueShift) + _br.read((distEntry >> 7) & 31);
                if (_br.failed()) return _br.error(ErrorCode::UnexpectedEnd);
                if (distance > capacity || distance > history + static_cast<SizeT>(out - base) || length > limit - done)
                    return ErrorCode::DataError;
                done += length;
                while (length) {
                    if (out == end) Z7_TRY(flush());
                    const UInt32 count = static_cast<UInt32>(std::min<SizeT>(length, static_cast<SizeT>(end - out)));
                    // Wide stores are legal only within both logical bounds.
                    if (count >= 8 && static_cast<SizeT>(end - out) >= static_cast<SizeT>(count) + 7 && limit - (done - length) >= UInt64(count) + 7)
                        copyWide(out, distance, count);
                    else for (UInt32 i = 0; i < count; ++i) out[i] = (out - distance)[i];
                    out += count; length -= count;
                }
            }
        } while (!_final);
        if (outSize && done != *outSize) return ErrorCode::UnexpectedEnd;
        Z7_TRY(flush());
        _processed = _br.processed();
        return {};
    }
private:
    bool readBlockHeader() {
        _final = _br.read(1) != 0;
        UInt32 type = _br.read(2);
        if (type == 0) {
            _br.align();
            UInt32 len = _br.read(16);
            UInt32 nlen = _br.read(16);
            if ((len ^ nlen) != 0xFFFF) return false;
            _stored = true; _storedSize = len;
            return true;
        }
        _stored = false;
        if (type == 1) {
            setFixedLen(_litLenLens);
            _nDist = kMaxDist;
            for (unsigned i = 0; i < _nDist; i++) _distLens[i] = 5;
        } else if (type == 2) {
            unsigned nLitLen = _br.read(5) + 257;
            unsigned nDist = _br.read(5) + 1;
            unsigned nCodeLen = _br.read(4) + 4;
            if (nLitLen > 286) return false;
            if (nDist > kMaxDist) return false;

            Byte levelLens[19] = {};
            for (unsigned i = 0; i < nCodeLen; i++)
                levelLens[kClOrder[i]] = (Byte)_br.read(3);
            if (!_levelTab.build(levelLens, 19, TableKind::CodeLen, _d64)) return false;

            Byte allLens[kMaxLitLen + kMaxDist] = {};
            unsigned i = 0;
            unsigned total = nLitLen + nDist;
            while (i < total) {
                UInt32 entry = _levelTab.decode(_br);
                UInt32 sym = entry >> kValueShift;
                if (!entry || _br.failed()) return false;

                if (sym < 16) { allLens[i++] = (Byte)sym; }
                else if (sym == 16) {
                    if (i == 0) return false;
                    unsigned rep = _br.read(2) + 3;
                    Byte val = allLens[i - 1];
                    if (rep > total - i) return false;
                    for (unsigned j = 0; j < rep; j++) allLens[i++] = val;
                } else if (sym == 17) {
                    unsigned rep = _br.read(3) + 3;
                    if (rep > total - i) return false;
                    for (unsigned j = 0; j < rep; j++) allLens[i++] = 0;
                } else if (sym == 18) {
                    unsigned rep = _br.read(7) + 11;
                    if (rep > total - i) return false;
                    for (unsigned j = 0; j < rep; j++) allLens[i++] = 0;
                } else return false;
            }
            if (i != total) return false;
            std::memcpy(_litLenLens, allLens, nLitLen);
            std::memcpy(_distLens, allLens + nLitLen, nDist);
            for (unsigned j = nLitLen; j < kMaxLitLen; j++) _litLenLens[j] = 0;
            for (unsigned j = nDist; j < kMaxDist; j++) _distLens[j] = 0;
            _nDist = nDist;
        } else {
            return false;
        }
        return !_br.failed() && _litLenLens[256] != 0
            && _litLenTab.build(_litLenLens, kMaxLitLen, TableKind::LitLen, _d64)
            && _distTab.build(_distLens, _nDist, TableKind::Distance, _d64);
    }
};

} // anonymous namespace

static struct DeflateReg {
    DeflateReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40108, "Deflate", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeflateDecoder>(false); },
            nullptr);
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40109, "Deflate64", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeflateDecoder>(true); },
            nullptr);
    }
} g_deflateReg;

} // namespace lib7z::codec

void __deflate_decoder_anchor() {}
