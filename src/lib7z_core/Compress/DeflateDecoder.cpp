// DeflateDecoder.cpp — Deflate/Deflate64 decoder (RFC 1951)
// Replaces: CPP/7zip/Compress/DeflateDecoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kHuffBits = 15;
static constexpr unsigned kEndBlock = 256;
static constexpr unsigned kMatchSym = 257;
static constexpr unsigned kMatchMin = 3;
static constexpr unsigned kMaxLitLen = 288;
static constexpr unsigned kMaxDist32 = 32;
static constexpr unsigned kMaxDist64 = 32;

// Huffman table (canonical, up to 15 bits)
struct HuffTable {
    UInt16 sym;
    Byte len;
};

static bool huffBuild(HuffTable* t, const Byte* lens, unsigned numSym) {
    std::memset(t, 0, (1u << kHuffBits) * sizeof(HuffTable));
    unsigned cnt[kHuffBits + 1] = {};
    for (unsigned i = 0; i < numSym; i++)
        if (lens[i] && lens[i] <= kHuffBits)
            cnt[lens[i]]++;
    UInt32 nextCode[kHuffBits + 1] = {};
    UInt32 code = 0;
    for (unsigned b = 1; b <= kHuffBits; b++) {
        code = (code + cnt[b - 1]) << 1;
        if (code + cnt[b] > (1u << b))
            return false;
        nextCode[b] = code;
    }
    for (unsigned sym = 0; sym < numSym; sym++) {
        unsigned len = lens[sym];
        if (len == 0)
            continue;
        if (len > kHuffBits)
            return false;
        UInt32 c = nextCode[len]++;
        UInt32 rev = 0;
        for (unsigned i = 0; i < len; i++) {
            rev = (rev << 1) | (c & 1);
            c >>= 1;
        }
        UInt32 step = 1u << len;
        for (UInt32 k = rev; k < (1u << kHuffBits); k += step) {
            if (t[k].len == 0) {
                t[k].sym = (UInt16)sym;
                t[k].len = (Byte)len;
            }
        }
    }
    return true;
}

static UInt32 huffDec(const HuffTable* t, UInt32 bits, unsigned* consumed) {
    const auto& e = t[bits & ((1u << kHuffBits) - 1)];
    if (e.len == 0) {
        *consumed = 0;
        return 0xFFFFFFFFu;
    }
    *consumed = e.len;
    return e.sym;
}

// Length/decode tables
static const UInt32 kLenStart[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                     31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const Byte kLenBits[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                  2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const Byte kDistBits[32] = {0, 0, 0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,  6,  6,
                                   7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14};

static UInt32 distStart(unsigned sym) {
    if (sym < 4)
        return sym + 1;
    return ((2u | (sym & 1)) << ((sym - 2) >> 1)) + 1;
}

// Fixed Huffman lengths
static void setFixedLen(Byte* ll, unsigned& nDist, bool d64) {
    std::memset(ll, 8, 144);
    std::memset(ll + 144, 9, 112);
    std::memset(ll + 256, 7, 24);
    std::memset(ll + 280, 8, 8);
    nDist = kMaxDist32;
    (void)d64;
}

static const Byte kClOrder[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

// Bit reader (LSB-first as Deflate uses)
class BitReader {
    const Byte* _p;
    const Byte* _end;
    UInt64 _buf;
    unsigned _bits;
    bool _failed = false;

  public:
    void init(const Byte* data, SizeT sz) {
        _p = data;
        _end = data + sz;
        _buf = 0;
        _bits = 0;
        _failed = false;
    }
    UInt32 read(unsigned n) {
        while (_bits < n && _p < _end) {
            _buf |= (UInt64)*_p++ << _bits;
            _bits += 8;
        }
        if (_bits < n) {
            _failed = true;
            return 0;
        }
        UInt32 v = (UInt32)_buf & ((1u << n) - 1);
        _buf >>= n;
        _bits -= n;
        return v;
    }
    UInt32 peek(unsigned n) {
        while (_bits < n && _p < _end) {
            _buf |= (UInt64)*_p++ << _bits;
            _bits += 8;
        }
        return (UInt32)_buf & ((1u << n) - 1);
    }
    void skip(unsigned n) {
        if (_bits < n) {
            _failed = true;
            return;
        }
        _buf >>= n;
        _bits -= n;
    }
    bool failed() const { return _failed; }
    auto remainingBytes() const -> SizeT { return (SizeT)(_end - _p) + _bits / 8; }
    void align() {
        unsigned r = _bits & 7;
        _buf >>= r;
        _bits -= r;
    }
    Byte readByte() {
        align();
        return (Byte)read(8);
    }
};

class DeflateDecoder : public ICoder {
    bool _d64;
    HuffTable _litLenTab[1u << kHuffBits];
    HuffTable _distTab[1u << kHuffBits];
    HuffTable _levelTab[1u << kHuffBits];
    Byte _litLenLens[kMaxLitLen];
    Byte _distLens[kMaxDist64];
    Byte _win[0x10000]; // 64KB sliding window
    SizeT _wpos;
    BitReader _br;
    std::vector<Byte> _input;
    std::vector<Byte> _preset;
    UInt64 _processed = 0;

    bool _final, _stored;
    UInt32 _storedSize;
    unsigned _nDist;

  public:
    explicit DeflateDecoder(bool d64) : _d64(d64), _wpos(0), _final(false), _stored(false), _storedSize(0), _nDist(0) {
        std::memset(_win, 0, sizeof(_win));
    }

    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }
    auto processedInputSize() const -> Result<UInt64> override { return _processed; }
    auto setPresetDictionary(const Byte* data, SizeT size) -> VoidResult override {
        SizeT capacity = _d64 ? 65536 : 32768;
        if (size && !data)
            return ErrorCode::InvalidArg;
        SizeT count = std::min(size, capacity);
        _preset.clear();
        if (count)
            _preset.assign(data + size - count, data + size);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64> outSize, IProgress*) -> VoidResult override {
        _wpos = 0;
        _processed = 0;
        if (!_preset.empty()) {
            SizeT capacity = _d64 ? 65536 : 32768;
            std::copy(_preset.begin(), _preset.end(), _win + capacity - _preset.size());
            _wpos = capacity;
        }
        _final = false;
        _stored = false;
        _input.clear();

        Byte buf[65536];
        for (;;) {
            auto r = inStream.read(buf, sizeof(buf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            _input.insert(_input.end(), buf, buf + n);
        }
        (void)inSize;
        _br.init(_input.data(), _input.size());

        UInt64 limit = outSize.has_value() ? outSize.value() : UInt64(0) - 1;
        UInt64 done = 0;

        do {
            if (!readBlockHeader() || _br.failed())
                return ErrorCode::DataError;
            if (_stored) {
                if (_storedSize > limit - done)
                    return ErrorCode::DataError;
                for (UInt32 i = 0; i < _storedSize; ++i) {
                    Byte value = _br.readByte();
                    if (_br.failed())
                        return ErrorCode::UnexpectedEnd;
                    Z7_TRY(putWindow(value, outStream));
                    ++done;
                }
                continue;
            }
            for (;;) {
                unsigned consumed = 0;
                UInt32 sym = huffDec(_litLenTab, _br.peek(kHuffBits), &consumed);
                if (!consumed)
                    return ErrorCode::DataError;
                _br.skip(consumed);
                if (_br.failed())
                    return ErrorCode::UnexpectedEnd;
                if (sym == kEndBlock)
                    break;
                if (sym < 256) {
                    if (done == limit)
                        return ErrorCode::DataError;
                    Z7_TRY(putWindow((Byte)sym, outStream));
                    ++done;
                    continue;
                }
                if (sym < kMatchSym || sym - kMatchSym >= 29)
                    return ErrorCode::DataError;
                sym -= kMatchSym;
                UInt32 len = (_d64 && sym == 28) ? 3 + _br.read(16) : kLenStart[sym] + _br.read(kLenBits[sym]);
                UInt32 dsym = huffDec(_distTab, _br.peek(kHuffBits), &consumed);
                if (!consumed || dsym >= _nDist || (!_d64 && dsym >= 30))
                    return ErrorCode::DataError;
                _br.skip(consumed);
                UInt32 dist = distStart(dsym) + _br.read(kDistBits[dsym]);
                if (_br.failed())
                    return ErrorCode::UnexpectedEnd;
                if (dist > done + _preset.size() || dist > (_d64 ? 65536u : 32768u) || len > limit - done)
                    return ErrorCode::DataError;
                for (UInt32 i = 0; i < len; ++i) {
                    Byte value = _win[(_wpos - dist) & (_d64 ? 0xFFFF : 0x7FFF)];
                    Z7_TRY(putWindow(value, outStream));
                    ++done;
                }
            }
        } while (!_final);
        if (outSize && done != *outSize)
            return ErrorCode::UnexpectedEnd;
        SizeT remaining = _wpos & (_d64 ? 0xFFFF : 0x7FFF);
        if (remaining)
            Z7_TRY(outStream.writeExact(_win, remaining));
        _processed = _input.size() - _br.remainingBytes();
        return {};
    }

  private:
    auto putWindow(Byte value, io::SequentialWriter& outStream) -> VoidResult {
        SizeT mask = _d64 ? 0xFFFF : 0x7FFF;
        _win[_wpos & mask] = value;
        ++_wpos;
        // Flush before a later byte can overwrite this completed window.
        if ((_wpos & mask) == 0)
            Z7_TRY(outStream.writeExact(_win, mask + 1));
        return {};
    }

    bool readBlockHeader() {
        _final = _br.read(1) != 0;
        UInt32 type = _br.read(2);
        if (type == 0) {
            _br.align();
            UInt32 len = _br.read(16);
            UInt32 nlen = _br.read(16);
            if ((len ^ nlen) != 0xFFFF)
                return false;
            _stored = true;
            _storedSize = len;
            return true;
        }
        _stored = false;
        if (type == 1) {
            setFixedLen(_litLenLens, _nDist, _d64);
            for (unsigned i = 0; i < _nDist; i++)
                _distLens[i] = 5;
        } else if (type == 2) {
            unsigned nLitLen = _br.read(5) + 257;
            unsigned nDist = _br.read(5) + 1;
            unsigned nCodeLen = _br.read(4) + 4;
            if (nLitLen > 286)
                return false;
            if (nDist > (_d64 ? kMaxDist64 : kMaxDist32))
                return false;

            Byte levelLens[19] = {};
            for (unsigned i = 0; i < nCodeLen; i++)
                levelLens[kClOrder[i]] = (Byte)_br.read(3);
            if (!huffBuild(_levelTab, levelLens, 19))
                return false;

            Byte allLens[kMaxLitLen + kMaxDist64] = {};
            unsigned i = 0;
            unsigned total = nLitLen + nDist;
            while (i < total) {
                UInt32 bits = _br.peek(kHuffBits);
                unsigned consumed = 0;
                UInt32 sym = huffDec(_levelTab, bits, &consumed);
                if (consumed == 0)
                    return false;
                _br.skip(consumed);

                if (sym < 16) {
                    allLens[i++] = (Byte)sym;
                } else if (sym == 16) {
                    if (i == 0)
                        return false;
                    unsigned rep = _br.read(2) + 3;
                    Byte val = allLens[i - 1];
                    if (rep > total - i)
                        return false;
                    for (unsigned j = 0; j < rep; j++)
                        allLens[i++] = val;
                } else if (sym == 17) {
                    unsigned rep = _br.read(3) + 3;
                    if (rep > total - i)
                        return false;
                    for (unsigned j = 0; j < rep; j++)
                        allLens[i++] = 0;
                } else if (sym == 18) {
                    unsigned rep = _br.read(7) + 11;
                    if (rep > total - i)
                        return false;
                    for (unsigned j = 0; j < rep; j++)
                        allLens[i++] = 0;
                } else
                    return false;
            }
            if (i != total)
                return false;
            std::memcpy(_litLenLens, allLens, nLitLen);
            std::memcpy(_distLens, allLens + nLitLen, nDist);
            for (unsigned j = nLitLen; j < kMaxLitLen; j++)
                _litLenLens[j] = 0;
            for (unsigned j = nDist; j < kMaxDist64; j++)
                _distLens[j] = 0;
            _nDist = nDist;
        } else {
            return false;
        }
        return !_br.failed() && _litLenLens[256] != 0 && huffBuild(_litLenTab, _litLenLens, kMaxLitLen) &&
               huffBuild(_distTab, _distLens, _nDist);
    }
};

} // anonymous namespace

static struct DeflateReg {
    DeflateReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40108, "Deflate", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeflateDecoder>(false); }, nullptr);
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40109, "Deflate64", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeflateDecoder>(true); }, nullptr);
    }
} g_deflateReg;

} // namespace lib7z::codec

void __deflate_decoder_anchor() {}
