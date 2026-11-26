// DeflateDecoder.cpp — Deflate/Deflate64 decoder (RFC 1951)
// Replaces: CPP/7zip/Compress/DeflateDecoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <array>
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

class BitReader;

// Short codes use one lookup. Long codes share compact suffix trees instead
// of reserving 2^15 entries. Only allocated suffix nodes need initialization.
template <unsigned RootBits, unsigned MaxSymbols, unsigned MaxBits = kHuffBits>
class HuffTable {
    static constexpr UInt16 kInvalid = 0xFFFF;
    static constexpr UInt16 kLeaf = 0x8000;
    struct Entry {
        UInt16 value;
        Byte len;
    };
    struct Node {
        UInt16 child[2];
    };
    std::array<Entry, 1u << RootBits> _root;
    std::array<Node, MaxSymbols*(MaxBits - RootBits)> _nodes;
    unsigned _used = 0;

    UInt16 newNode() {
        if (_used == _nodes.size())
            return kInvalid;
        const auto index = static_cast<UInt16>(_used++);
        _nodes[index] = {{kInvalid, kInvalid}};
        return index;
    }

  public:
    bool build(const Byte* lens, unsigned numSym) {
        if (numSym > MaxSymbols)
            return false;
        unsigned counts[MaxBits + 1] = {};
        for (unsigned i = 0; i < numSym; ++i) {
            if (lens[i] > MaxBits)
                return false;
            ++counts[lens[i]];
        }
        UInt32 next[MaxBits + 1] = {};
        UInt32 code = 0;
        for (unsigned bits = 1; bits <= MaxBits; ++bits) {
            code = (code + (bits == 1 ? 0 : counts[bits - 1])) << 1;
            if (code + counts[bits] > (1u << bits))
                return false;
            next[bits] = code;
        }
        _root.fill({kInvalid, 0});
        _used = 0;
        for (unsigned sym = 0; sym < numSym; ++sym) {
            const unsigned len = lens[sym];
            if (!len)
                continue;
            UInt32 value = next[len]++, reversed = 0;
            for (unsigned i = 0; i < len; ++i) {
                reversed = (reversed << 1) | (value & 1);
                value >>= 1;
            }
            if (len <= RootBits) {
                for (UInt32 i = reversed; i < _root.size(); i += 1u << len)
                    _root[i] = {static_cast<UInt16>(sym), static_cast<Byte>(len)};
                continue;
            }
            auto& entry = _root[reversed & ((1u << RootBits) - 1)];
            if (!entry.len) {
                entry = {newNode(), static_cast<Byte>(RootBits + 1)};
                if (entry.value == kInvalid)
                    return false;
            }
            UInt16 index = entry.value;
            for (unsigned bit = RootBits; bit < len; ++bit) {
                auto& child = _nodes[index].child[(reversed >> bit) & 1];
                if (bit + 1 == len) {
                    child = static_cast<UInt16>(kLeaf | sym);
                } else {
                    if (child == kInvalid)
                        child = newNode();
                    if (child == kInvalid || (child & kLeaf))
                        return false;
                    index = child;
                }
            }
        }
        return true;
    }
    UInt32 decode(BitReader& reader) const;
};

static_assert(sizeof(HuffTable<10, kMaxLitLen>) + sizeof(HuffTable<6, kMaxDist64>) + sizeof(HuffTable<7, 19, 7>) <=
                  12 * 1024,
              "Deflate Huffman tables must fit within 12 KiB");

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
    Byte _input[65536];
    const Byte* _p;
    const Byte* _end;
    io::SequentialReader* _stream;
    IProgress* _progress;
    const UInt64* _written;
    UInt64 _limit, _received;
    UInt64 _buf;
    unsigned _bits;
    bool _failed, _eof;
    ErrorCode _error;

    bool refill() {
        if (_eof || _error != ErrorCode::Ok)
            return false;
        SizeT request = static_cast<SizeT>(std::min<UInt64>(sizeof(_input), _limit - _received));
        if (!request)
            return false;
        if (!reportProgress()) {
            _error = ErrorCode::ProgressAbort;
            return false;
        }
        auto result = _stream->read(_input, request);
        if (!result) {
            _error = result.error();
            return false;
        }
        _p = _input;
        _end = _input + result.value();
        _received += result.value();
        _eof = _p == _end;
        return !_eof;
    }

  public:
    void init(io::SequentialReader& stream, UInt64 limit, IProgress* progress, const UInt64& written) {
        _stream = &stream;
        _limit = limit;
        _progress = progress;
        _written = &written;
        _p = _end = _input;
        _received = _buf = _bits = 0;
        _failed = _eof = false;
        _error = ErrorCode::Ok;
    }
    UInt32 read(unsigned n) {
        UInt32 v = peek(n);
        skip(n);
        return v;
    }
    UInt32 peek(unsigned n) {
        while (_bits < n && (_p != _end || refill())) {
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
    bool failed() const { return _failed || _error != ErrorCode::Ok; }
    auto error(ErrorCode fallback) const -> ErrorCode { return _error == ErrorCode::Ok ? fallback : _error; }
    auto processed() const -> UInt64 { return _received - (_end - _p) - _bits / 8; }
    bool reportProgress() const {
        if (!_progress)
            return true;
        UInt64 consumed = processed();
        return _progress->onProgress(&consumed, _written);
    }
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

template <unsigned RootBits, unsigned MaxSymbols, unsigned MaxBits>
UInt32 HuffTable<RootBits, MaxSymbols, MaxBits>::decode(BitReader& reader) const {
    const auto& entry = _root[reader.peek(RootBits)];
    if (!entry.len)
        return 0xFFFFFFFFu;
    if (entry.len <= RootBits) {
        reader.skip(entry.len);
        return entry.value;
    }
    const UInt32 bits = reader.peek(MaxBits);
    UInt16 index = entry.value;
    for (unsigned bit = RootBits; bit < MaxBits; ++bit) {
        const UInt16 child = _nodes[index].child[(bits >> bit) & 1];
        if (child == kInvalid)
            break;
        if (child & kLeaf) {
            reader.skip(bit + 1);
            return child & ~kLeaf;
        }
        index = child;
    }
    return 0xFFFFFFFFu;
}

class DeflateDecoder : public ICoder {
    bool _d64;
    HuffTable<10, kMaxLitLen> _litLenTab;
    HuffTable<6, kMaxDist64> _distTab;
    HuffTable<7, 19, 7> _levelTab;
    Byte _litLenLens[kMaxLitLen];
    Byte _distLens[kMaxDist64];
    Byte _win[0x10000]; // 64KB sliding window
    SizeT _wpos;
    BitReader _br;
    std::vector<Byte> _preset;
    UInt64 _processed = 0, _written = 0;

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
              std::optional<UInt64> outSize, IProgress* progress) -> VoidResult override {
        _wpos = 0;
        _processed = _written = 0;
        if (!_preset.empty()) {
            SizeT capacity = _d64 ? 65536 : 32768;
            std::copy(_preset.begin(), _preset.end(), _win + capacity - _preset.size());
            _wpos = capacity;
        }
        _final = false;
        _stored = false;
        _br.init(inStream, inSize.value_or(UINT64_MAX), progress, _written);

        UInt64 limit = outSize.has_value() ? outSize.value() : UInt64(0) - 1;
        UInt64 done = 0;

        do {
            if (!readBlockHeader() || _br.failed())
                return _br.error(ErrorCode::DataError);
            if (_stored) {
                if (_storedSize > limit - done)
                    return ErrorCode::DataError;
                for (UInt32 i = 0; i < _storedSize; ++i) {
                    Byte value = _br.readByte();
                    if (_br.failed())
                        return _br.error(ErrorCode::UnexpectedEnd);
                    Z7_TRY(putWindow(value, outStream));
                    ++done;
                }
                continue;
            }
            for (;;) {
                UInt32 sym = _litLenTab.decode(_br);
                if (sym == 0xFFFFFFFFu)
                    return _br.error(ErrorCode::DataError);
                if (_br.failed())
                    return _br.error(ErrorCode::UnexpectedEnd);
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
                UInt32 dsym = _distTab.decode(_br);
                if (dsym >= _nDist || (!_d64 && dsym >= 30))
                    return _br.error(ErrorCode::DataError);
                UInt32 dist = distStart(dsym) + _br.read(kDistBits[dsym]);
                if (_br.failed())
                    return _br.error(ErrorCode::UnexpectedEnd);
                if (dist > done + _preset.size() || dist > (_d64 ? 65536u : 32768u) || len > limit - done)
                    return ErrorCode::DataError;
                Z7_TRY(copyMatch(dist, len, outStream));
                done += len;
            }
        } while (!_final);
        if (outSize && done != *outSize)
            return ErrorCode::UnexpectedEnd;
        SizeT remaining = _wpos & (_d64 ? 0xFFFF : 0x7FFF);
        if (remaining)
            Z7_TRY(flushWindow(outStream, remaining));
        _processed = _br.processed();
        return {};
    }

  private:
    auto flushWindow(io::SequentialWriter& outStream, SizeT size) -> VoidResult {
        Z7_TRY(outStream.writeExact(_win, size));
        _written += size;
        if (!_br.reportProgress())
            return ErrorCode::ProgressAbort;
        return {};
    }

    auto copyMatch(UInt32 distance, UInt32 length, io::SequentialWriter& outStream) -> VoidResult {
        const SizeT capacity = _d64 ? 65536 : 32768;
        const SizeT mask = capacity - 1;
        while (length) {
            const SizeT destPos = _wpos & mask;
            const SizeT sourcePos = (_wpos - distance) & mask;
            const SizeT count = std::min<SizeT>(length, std::min(capacity - destPos, capacity - sourcePos));
            Byte* const dest = _win + destPos;
            const Byte* const source = _win + sourcePos;
            if (distance == 1) {
                std::memset(dest, *source, count);
            } else if (dest + count <= source || source + count <= dest) {
                std::memcpy(dest, source, count);
            } else {
                // LZ matches may read the bytes they just wrote. A forward
                // pointer walk preserves that behavior without ring indexing.
                for (SizeT i = 0; i < count; ++i)
                    dest[i] = source[i];
            }
            _wpos += count;
            length -= static_cast<UInt32>(count);
            if (destPos + count == capacity)
                Z7_TRY(flushWindow(outStream, capacity));
        }
        return {};
    }

    auto putWindow(Byte value, io::SequentialWriter& outStream) -> VoidResult {
        SizeT mask = _d64 ? 0xFFFF : 0x7FFF;
        _win[_wpos & mask] = value;
        ++_wpos;
        // Flush before a later byte can overwrite this completed window.
        if ((_wpos & mask) == 0)
            Z7_TRY(flushWindow(outStream, mask + 1));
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
            if (!_levelTab.build(levelLens, 19))
                return false;

            Byte allLens[kMaxLitLen + kMaxDist64] = {};
            unsigned i = 0;
            unsigned total = nLitLen + nDist;
            while (i < total) {
                UInt32 sym = _levelTab.decode(_br);
                if (sym == 0xFFFFFFFFu || _br.failed())
                    return false;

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
        return !_br.failed() && _litLenLens[256] != 0 && _litLenTab.build(_litLenLens, kMaxLitLen) &&
               _distTab.build(_distLens, _nDist);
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
