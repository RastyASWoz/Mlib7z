// QuantumDecoder.cpp — Quantum decoder (range coder + adaptive model + LZ77)
// Replaces: CPP/7zip/Compress/QuantumDecoder.cpp (~355 lines)
// Used by: CAB format

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "CpuArch.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kNumLitSelectors = 4;
static constexpr unsigned kNumMatchSelectors = 3;
static constexpr unsigned kNumSelectors = kNumLitSelectors + kNumMatchSelectors;
static constexpr unsigned kNumLitSymbols = 256;
static constexpr unsigned kNumLenSymbols = 27;
static constexpr unsigned kMatchMinLen = 3;
static constexpr unsigned kFreqSumMax = 3800;
static constexpr unsigned kUpdateStep = 8;
static constexpr unsigned kMaxModelItems = 48;

class RangeDecoder {
    UInt32 _low, _range, _code;
    const Byte* _buf;
    const Byte* _lim;
    unsigned _bitOff;

  public:
    bool init(const Byte* d, SizeT sz) {
        if (sz < 2)
            return false;
        _code = ((UInt32)d[0] << 8) | d[1];
        _buf = d + 2;
        _lim = d + sz;
        _bitOff = 0;
        _low = 0;
        _range = 0x10000;
        return true;
    }
    bool overflow() const { return _buf > _lim; }

    UInt32 readBits(unsigned n) {
        UInt32 v = GetBe32(_buf) << _bitOff;
        _bitOff += n;
        _buf += _bitOff >> 3;
        _bitOff &= 7;
        return v >> (32 - n);
    }

    UInt32 threshold(UInt32 total) const { return ((_code + 1) * total - 1) / _range; }

    void decode(UInt32 start, UInt32 end, UInt32 total) {
        UInt32 hi = 0 - (_low + end * _range / total);
        UInt32 offset = start * _range / total;
        UInt32 lo = _low + offset;
        _code -= offset;
        unsigned nb = 0;
        lo ^= hi;
        while (lo & 0x8000) {
            lo <<= 1;
            hi <<= 1;
            nb++;
        }
        lo ^= hi;
        UInt32 an = lo & hi;
        while (an & 0x4000) {
            an <<= 1;
            lo <<= 1;
            hi <<= 1;
            nb++;
        }
        _low = lo;
        _range = ((~hi - lo) & 0xFFFF) + 1;
        if (nb)
            _code = (_code << nb) + readBits(nb);
    }

    bool finish() {
        unsigned nb = 2 + ((14 - _bitOff) & 7);
        if (readBits(nb) != 0)
            return false;
        return _buf == _lim;
    }
};

class ModelDecoder {
    Byte _vals[kMaxModelItems];
    UInt16 _freqs[kMaxModelItems + 1];
    unsigned _numItems;
    unsigned _reorderCnt;

  public:
    void init(unsigned n, unsigned startVal) {
        _numItems = n;
        _reorderCnt = 4;
        for (unsigned i = 0; i < n; i++) {
            _freqs[i] = (UInt16)n;
            _vals[i] = (Byte)(startVal + i);
        }
        _freqs[n] = 0;
    }

    unsigned decode(RangeDecoder* rc) {
        if (_freqs[0] > kFreqSumMax)
            normalize();
        unsigned freq0 = _freqs[0];
        _freqs[0] = (UInt16)(freq0 + kUpdateStep);
        unsigned threshold = rc->threshold(freq0);
        UInt16* freqs = &_freqs[1];
        unsigned freq = *freqs;
        while (freq > threshold) {
            *freqs++ = (UInt16)(freq + kUpdateStep);
            freq = *freqs;
        }
        unsigned res = _vals[freqs - _freqs - 1];
        rc->decode(freq, freqs[-1] - kUpdateStep, freq0);
        return res;
    }

  private:
    void normalize() {
        if (--_reorderCnt == 0) {
            _reorderCnt = 50;
            for (unsigned i = _numItems; i > 0; i--) {
                unsigned f = _freqs[i - 1];
                _freqs[i - 1] = (UInt16)((f - _freqs[i] + 1) >> 1);
            }
            // Re-sort by frequency
            for (unsigned i = 0; i < _numItems - 1; i++) {
                UInt16 f = _freqs[i];
                for (unsigned k = i + 1; k < _numItems; k++) {
                    if (f < _freqs[k]) {
                        _freqs[i] = _freqs[k];
                        _freqs[k] = f;
                        f = _freqs[i];
                        Byte t = _vals[i];
                        _vals[i] = _vals[k];
                        _vals[k] = t;
                    }
                }
            }
            unsigned s = 0;
            for (unsigned i = _numItems; i > 0; i--) {
                s += _freqs[i - 1];
                _freqs[i - 1] = (UInt16)s;
            }
        } else {
            unsigned next = 1;
            for (unsigned i = _numItems; i > 0; i--) {
                unsigned f = _freqs[i - 1] >> 1;
                if (f < next)
                    f = next;
                _freqs[i - 1] = (UInt16)f;
                next = f + 1;
            }
        }
    }
};

class QuantumDecoder : public ICoder {
    std::vector<Byte> _win;
    SizeT _winSize;
    SizeT _winPos;
    bool _overWin;
    unsigned _numDictBits;

    ModelDecoder _selector;
    ModelDecoder _literals[kNumLitSelectors];
    ModelDecoder _posSlot[kNumMatchSelectors];
    ModelDecoder _lenSlot;

  public:
    QuantumDecoder() : _winSize(0), _winPos(0), _overWin(false), _numDictBits(0) {}

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (size < 1)
            return ErrorCode::InvalidArg;
        _numDictBits = data[0];
        if (_numDictBits > 21)
            return ErrorCode::InvalidArg;
        unsigned sz = _numDictBits < 15 ? 15 : _numDictBits;
        _winSize = (SizeT)1 << sz;
        _win.resize(_winSize);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64> outSize, IProgress*) -> VoidResult override {
        if (!outSize)
            return ErrorCode::InvalidArg;

        std::vector<Byte> src;
        Byte b[65536];
        for (;;) {
            auto r = inStream.read(b, sizeof(b));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            src.insert(src.end(), b, b + n);
        }

        RangeDecoder rc;
        if (!rc.init(src.data(), src.size()))
            return ErrorCode::DataError;

        _winPos = 0;
        _overWin = false;
        _selector.init(kNumSelectors, 0);
        for (unsigned i = 0; i < kNumLitSelectors; i++)
            _literals[i].init(kNumLitSymbols, i * kNumLitSymbols);
        unsigned numItems = _numDictBits == 0 ? 1 : _numDictBits * 2;
        for (unsigned i = 0; i < kNumMatchSelectors; i++)
            _posSlot[i].init(std::min(numItems, 24u + i * 6 + ((i + 1) & 2) * 3), 0);
        _lenSlot.init(kNumLenSymbols, kMatchMinLen + kNumMatchSelectors - 1);

        std::vector<Byte> output;
        UInt32 remaining = (UInt32)outSize.value();
        SizeT wp = 0;

        while (remaining) {
            if (rc.overflow())
                return ErrorCode::DataError;
            unsigned sel = _selector.decode(&rc);

            if (sel < kNumLitSelectors) {
                Byte lit = (Byte)_literals[sel].decode(&rc);
                output.push_back(lit);
                _win[wp++ & (_winSize - 1)] = lit;
                remaining--;
            } else {
                unsigned len = sel - kNumLitSelectors + kMatchMinLen;
                if (sel == kNumLitSelectors + kNumMatchSelectors - 1) {
                    len = _lenSlot.decode(&rc);
                    if (len >= 6 + kMatchMinLen + kNumMatchSelectors - 1) {
                        len -= 2 + kMatchMinLen + kNumMatchSelectors - 1;
                        unsigned nb = len >> 2;
                        len = ((4 | (len & 3)) << nb) - 8 + 6 + kMatchMinLen + kNumMatchSelectors - 1;
                        if (nb < 6)
                            len += rc.readBits(nb);
                    }
                }
                UInt32 dist = _posSlot[sel - kNumLitSelectors].decode(&rc);
                if (dist >= 4) {
                    unsigned nb = (dist >> 1) - 1;
                    dist = ((2 | (dist & 1)) << nb) + rc.readBits(nb);
                }
                if (len > remaining)
                    len = remaining;
                remaining -= len;

                Int64 srcPos = (Int64)wp - (Int64)dist - 1;
                for (UInt32 j = 0; j < len; j++) {
                    SizeT idx = (srcPos + j) & (_winSize - 1);
                    Byte c = _win[idx];
                    output.push_back(c);
                    _win[wp++ & (_winSize - 1)] = c;
                }
            }
        }

        if (!rc.finish())
            return ErrorCode::DataError;
        if (!output.empty())
            Z7_TRY(outStream.writeExact(output.data(), output.size()));
        return {};
    }
};

static struct QuantumDecoderReg {
    QuantumDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40203, "Quantum", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<QuantumDecoder>(); }, nullptr);
    }
} g_quantumDecoderReg;

} // anonymous namespace
} // namespace lib7z::codec
