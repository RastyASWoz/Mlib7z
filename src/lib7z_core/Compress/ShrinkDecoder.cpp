// ShrinkDecoder.cpp — Shrink decoder (old PKZip method)
// Replaces: CPP/7zip/Compress/ShrinkDecoder.cpp (~244 lines)
// Method: dynamic LZW tree with partial clearing (kNumMaxBits=13)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kNumMaxBits = 13;
static constexpr unsigned kNumItems = 1u << kNumMaxBits; // 8192
static constexpr unsigned kEmpty = 256;
static constexpr unsigned kNumMinBits = 9;

class ShrinkDecoder : public ICoder {
    UInt16 _parents[kNumItems];
    Byte _suffixes[kNumItems];
    Byte _stack[kNumItems];

    std::vector<Byte> _input;
    SizeT _bytePos;
    UInt64 _buf;
    unsigned _bits;

    UInt32 readBits(unsigned n) {
        while (_bits < n && _bytePos < _input.size()) {
            _buf |= (UInt64)_input[_bytePos++] << _bits;
            _bits += 8;
        }
        UInt32 v = (UInt32)_buf & ((1u << n) - 1);
        _buf >>= n;
        _bits -= n;
        return v;
    }
    bool eof() const { return _bytePos >= _input.size() && _bits < 8; }

  public:
    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64> outSize, IProgress*) -> VoidResult override {
        _input.clear();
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
            _input.insert(_input.end(), b, b + n);
        }

        for (unsigned i = 0; i < kNumItems; i++)
            _parents[i] = kEmpty;

        std::vector<Byte> output;
        unsigned numBits = kNumMinBits;
        unsigned head = 257;
        int lastSym = -1;
        Byte lastChar = 0;

        for (;;) {
            if (eof())
                break;
            UInt32 sym = readBits(numBits);
            if (eof())
                break;

            if (sym == 256) { // escape
                sym = readBits(numBits);
                if (eof())
                    break;
                if (sym == 1) { // increase bits
                    if (numBits < kNumMaxBits) {
                        numBits++;
                        continue;
                    }
                    break;
                }
                if (sym == 2) { // clear tree
                    unsigned i;
                    for (i = 0; i < kNumItems; i++)
                        _stack[i] = 0;
                    for (i = 257; i < kNumItems; i++) {
                        unsigned p = _parents[i];
                        if (p != kEmpty)
                            _stack[p] = 1;
                    }
                    for (i = 257; i < kNumItems; i++)
                        if (_stack[i] == 0)
                            _parents[i] = kEmpty;
                    head = 257;
                    continue;
                }
                break; // unknown escape code
            }

            if (outSize && output.size() >= outSize.value())
                break;

            bool needPrev = false;
            if (head < kNumItems && lastSym >= 0) {
                while (head < kNumItems && _parents[head] != kEmpty)
                    head++;
                if (head < kNumItems) {
                    needPrev = true;
                    _parents[head] = (UInt16)lastSym;
                    _suffixes[head] = lastChar;
                    head++;
                }
            }

            lastSym = (int)sym;
            unsigned cur = sym, i = 0;
            while (cur >= 256) {
                _stack[i++] = _suffixes[cur];
                cur = _parents[cur];
                if (cur == kEmpty || i >= kNumItems)
                    break;
            }
            if (cur == kEmpty || i >= kNumItems)
                break;
            _stack[i++] = (Byte)cur;
            lastChar = (Byte)cur;
            if (needPrev)
                _suffixes[head - 1] = (Byte)cur;

            do {
                output.push_back(_stack[--i]);
            } while (i);
        }

        if (!output.empty())
            Z7_TRY(outStream.writeExact(output.data(), output.size()));
        return {};
    }
};

static struct ShrinkDecoderReg {
    ShrinkDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40102, "Shrink", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<ShrinkDecoder>(); }, nullptr);
    }
} g_shrinkDecoderReg;

} // anonymous namespace
} // namespace lib7z::codec
