// ImplodeDecoder.cpp — PKZip Implode decoder (Shannon-Fano trees + LZ77)
// Replaces: CPP/7zip/Compress/ImplodeDecoder.cpp (~250 lines)
// Method ID: 0x40106

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kNumHuffBits = 16;
static constexpr unsigned kNumDistDirBitsSmall = 6;
static constexpr unsigned kNumDistDirBitsBig = 7;
static constexpr unsigned kNumLenDirBits = 8;
static constexpr unsigned kLitTableSize = 256;
static constexpr unsigned kDistTableSize = 64;
static constexpr unsigned kLenTableSize = 64;
static constexpr unsigned kMaxHuffTableSize = 256;
static constexpr unsigned kHistorySize = 8192;

class ShannonFano {
    UInt32 _limits[kNumHuffBits + 1];
    UInt32 _poses[kNumHuffBits + 1];
    Byte _symbols[kMaxHuffTableSize];

  public:
    bool build(const Byte* lens, unsigned numSym) {
        unsigned cnt[kNumHuffBits + 1] = {};
        for (unsigned i = 0; i < numSym; i++)
            cnt[lens[i]]++;
        UInt32 startPos = 1u << kNumHuffBits;
        unsigned sum = 0;
        for (unsigned i = 1; i <= kNumHuffBits; i++) {
            UInt32 range = (UInt32)cnt[i] << (kNumHuffBits - i);
            if (startPos < range)
                return false;
            startPos -= range;
            _limits[i] = startPos;
            _poses[i] = sum;
            sum += cnt[i];
            cnt[i] = sum;
        }
        if (startPos != 0)
            return false;
        for (unsigned i = 0; i < numSym; i++) {
            unsigned len = lens[i];
            if (len)
                _symbols[--cnt[len]] = (Byte)i;
        }
        return true;
    }

    UInt32 decode(UInt32 val, unsigned* used) const {
        unsigned n;
        for (n = 1; val < _limits[n]; n++)
            ;
        *used = n;
        return _symbols[_poses[n] + ((val - _limits[n]) >> (kNumHuffBits - n))];
    }
};

class ImplodeDecoder : public ICoder {
    Byte _flags;

    std::vector<Byte> _src;
    SizeT _bytePos;
    UInt64 _buf;
    unsigned _bits;

    UInt32 readBits(unsigned n) {
        while (_bits < n && _bytePos < _src.size()) {
            _buf |= (UInt64)_src[_bytePos++] << _bits;
            _bits += 8;
        }
        UInt32 v = (UInt32)_buf & ((1u << n) - 1);
        _buf >>= n;
        _bits -= n;
        return v;
    }
    Byte readByte() { return (Byte)readBits(8); }

  public:
    ImplodeDecoder() : _flags(0) {}

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (size == 0)
            return ErrorCode::InvalidArg;
        _flags = data[0];
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64> outSize, IProgress*) -> VoidResult override {
        if (!outSize)
            return ErrorCode::InvalidArg;

        _src.clear();
        _bytePos = 0;
        _buf = 0;
        _bits = 0;
        Byte b[65536];
        for (;;) {
            auto r = inStream.read(b, sizeof(b));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            _src.insert(_src.end(), b, b + n);
        }

        unsigned distBits = (_flags & 2) ? kNumDistDirBitsBig : kNumDistDirBitsSmall;
        bool litersOn = (_flags & 4) != 0;
        unsigned minMatchLen = litersOn ? 3 : 2;

        ShannonFano litSF, lenSF, distSF;
        if (litersOn && !buildSF(litSF, kLitTableSize))
            return ErrorCode::DataError;
        if (!buildSF(lenSF, kLenTableSize))
            return ErrorCode::DataError;
        if (!buildSF(distSF, kDistTableSize))
            return ErrorCode::DataError;

        std::vector<Byte> output;
        std::vector<Byte> window(kHistorySize);
        SizeT wpos = 0;
        UInt64 pos = 0, limit = outSize.value();

        while (pos < limit) {
            if (readBits(1)) {
                Byte c;
                if (litersOn) {
                    UInt32 val = readBits(kNumHuffBits);
                    unsigned used;
                    UInt32 sym = litSF.decode(val, &used);
                    c = (Byte)sym;
                } else
                    c = readByte();
                output.push_back(c);
                window[wpos++ & (kHistorySize - 1)] = c;
                pos++;
            } else {
                UInt32 lowDist = readBits(distBits);
                UInt32 val = readBits(kNumHuffBits);
                unsigned used;
                UInt32 dist = (distSF.decode(val, &used) << distBits) + lowDist;
                val = readBits(kNumHuffBits);
                UInt32 len = lenSF.decode(val, &used);
                if (len == kLenTableSize - 1)
                    len += readBits(kNumLenDirBits);
                len += minMatchLen;
                if (pos + len > limit)
                    len = (UInt32)(limit - pos);

                for (UInt32 i = 0; i < len; i++) {
                    Byte c = dist < pos ? window[(wpos - dist - 1) & (kHistorySize - 1)] : (Byte)0;
                    output.push_back(c);
                    window[wpos++ & (kHistorySize - 1)] = c;
                }
                pos += len;
            }
        }
        if (!output.empty())
            Z7_TRY(outStream.writeExact(output.data(), output.size()));
        return {};
    }

  private:
    bool buildSF(ShannonFano& sf, unsigned numSym) {
        Byte levels[kMaxHuffTableSize] = {};
        unsigned numRecs = readByte() + 1;
        unsigned idx = 0;
        for (unsigned r = 0; r < numRecs; r++) {
            Byte b = readByte();
            unsigned level = (b & 0xF) + 1;
            unsigned rep = (b >> 4) + 1;
            if (idx + rep > numSym)
                return false;
            for (unsigned j = 0; j < rep; j++)
                levels[idx++] = (Byte)level;
        }
        return idx == numSym && sf.build(levels, numSym);
    }
};

static struct ImplodeDecoderReg {
    ImplodeDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40106, "Implode", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<ImplodeDecoder>(); }, nullptr);
    }
} g_implodeDecoderReg;

} // anonymous namespace
} // namespace lib7z::codec
