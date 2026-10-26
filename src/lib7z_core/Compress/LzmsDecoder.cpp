// LzmsDecoder.cpp -- LZMS decoder (WIM optimized compression)
// Replaces: CPP/7zip/Compress/LzmsDecoder.cpp (~619 lines)
// Algorithm: Range coder + adaptive Huffman + LZ77 with delta matches

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"
#include "HuffEnc.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {
struct InvalidLzms {};

static constexpr unsigned kNumLitSyms = 256;
static constexpr unsigned kNumLenSyms = 54;
static constexpr unsigned kNumPosSyms = 799;
static constexpr unsigned kNumPowerSyms = 8;
static constexpr unsigned kNumProbBits = 6;
static constexpr unsigned kProbLimit = 1u << kNumProbBits;
static constexpr UInt32 kInitialProb = 48;
static constexpr UInt64 kInitialHist = 0x55555555;
static constexpr unsigned kNumReps = 3;
static constexpr unsigned kNumMainProbs = 16;
static constexpr unsigned kNumMatchProbs = 32;
static constexpr unsigned kNumRepProbs = 64;
static constexpr unsigned kHuffBits = 15;

// Position slot tables (from legacy static init)
static Byte g_posBits[kNumPosSyms];
static UInt32 g_posBases[kNumPosSyms];
static UInt32 g_lenBases[kNumLenSyms];
static const Byte kLenBits[kNumLenSyms] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  0,  0,
                                           0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,  2,  2,
                                           3, 3, 3, 3, 4, 4, 4, 4, 4, 5, 5, 6, 7, 8, 9, 10, 16, 30};
static const Byte kPosRuns[31] = {8,  0,  9,  7,   10, 15, 15, 20, 20, 30, 33, 40, 42, 45, 60, 73,
                                  80, 85, 95, 105, 6,  0,  0,  0,  0,  0,  0,  0,  0,  0,  1};

struct LzmsInit {
    LzmsInit() {
        unsigned sum = 0;
        for (unsigned i = 0; i < 31; i++) {
            unsigned t = kPosRuns[i];
            for (unsigned y = 0; y < t; y++)
                g_posBits[sum + y] = (Byte)i;
            sum += t;
        }
        UInt64 base = 1;
        for (unsigned i = 0; i < kNumPosSyms; i++) {
            g_posBases[i] = (UInt32)base;
            base += (UInt64)1 << g_posBits[i];
        }
        base = 1;
        for (unsigned i = 0; i < kNumLenSyms; i++) {
            g_lenBases[i] = (UInt32)base;
            base += (UInt64)1 << kLenBits[i];
        }
    }
} g_lzmsInit;

// Adaptive probability entry
struct ProbEntry {
    UInt32 prob;
    UInt64 hist;
    void init() {
        prob = kInitialProb;
        hist = kInitialHist;
    }
    UInt32 getProb() const {
        UInt32 p = prob;
        if (p == 0)
            p = 1;
        else if (p == kProbLimit)
            p = kProbLimit - 1;
        return p;
    }
    void update(unsigned bit) {
        prob += (UInt32)((Int32)(hist >> (kProbLimit - 1)) - (Int32)bit);
        hist = (hist << 1) | bit;
    }
};

// Range decoder
struct RangeDec {
    UInt32 range, code;
    const Byte* cur;
    const Byte* end;

    bool init(const Byte* d, SizeT size) {
        code = ((UInt32)GetUi16(d)) << 16 | GetUi16(d + 2);
        cur = d + 4;
        end = d + size;
        range = 0xFFFFFFFF;
        return code < range;
    }
    void normalize() {
        if (range <= 0xFFFF) {
            if (end - cur < 2)
                throw InvalidLzms{};
            range <<= 16;
            code <<= 16;
            code |= GetUi16(cur);
            cur += 2;
        }
    }
    unsigned decode(UInt32* state, unsigned numSt, ProbEntry* probs) {
        UInt32 st = *state;
        ProbEntry* e = &probs[st];
        st = (st << 1) & (numSt - 1);
        UInt32 prob = e->getProb();
        normalize();
        UInt32 bound = (range >> kNumProbBits) * prob;
        if (code < bound) {
            range = bound;
            *state = st;
            e->update(0);
            return 0;
        } else {
            range -= bound;
            code -= bound;
            *state = st | 1;
            e->update(1);
            return 1;
        }
    }
};

// Canonical MSB-first adaptive Huffman codes. The alphabet for distances
// depends on the uncompressed chunk size, not the maximum format alphabet.
template <unsigned kNumSyms, unsigned kRebuildFreq, unsigned kTableBits>
struct AdHuffDec {
    UInt32 rebuildRem, numSyms, freqs[kNumSyms];
    UInt32 counts[16]{}, codes[16]{}, starts[16]{};
    std::vector<UInt16> symbols;
    void init(unsigned n = kNumSyms) {
        rebuildRem = kRebuildFreq;
        numSyms = n;
        for (unsigned i = 0; i < n; ++i)
            freqs[i] = 1;
        regenerate();
    }
    void regenerate() {
        UInt32 values[kNumSyms];
        Byte levels[kNumSyms];
        Huffman_Generate(freqs, values, levels, numSyms, kHuffBits);
        std::memset(counts, 0, sizeof(counts));
        symbols.clear();
        for (unsigned i = 0; i < numSyms; ++i)
            if (levels[i])
                ++counts[levels[i]];
        UInt32 code = 0, start = 0;
        for (unsigned length = 1; length <= 15; ++length) {
            code = (code + counts[length - 1]) << 1;
            if (code + counts[length] > (1u << length))
                throw InvalidLzms{};
            codes[length] = code;
            starts[length] = start;
            start += counts[length];
            for (unsigned i = 0; i < numSyms; ++i)
                if (levels[i] == length)
                    symbols.push_back((UInt16)i);
        }
    }
    void rebuild() {
        regenerate();
        rebuildRem = kRebuildFreq;
        for (unsigned i = 0; i < numSyms; ++i)
            freqs[i] = (freqs[i] >> 1) + 1;
    }
    UInt32 decode(UInt32 value, unsigned* used) {
        for (unsigned length = 1; length <= 15; ++length) {
            UInt32 prefix = value >> (15 - length);
            if (prefix >= codes[length] && prefix - codes[length] < counts[length]) {
                *used = length;
                return symbols[starts[length] + prefix - codes[length]];
            }
        }
        throw InvalidLzms{};
    }
};

// Bit reader (reads backward from end of buffer!)
struct BitReader {
    const Byte* buf;
    const Byte* begin;
    unsigned bitPos;
    void init(const Byte* d, SizeT sz) {
        begin = d;
        buf = d + sz;
        bitPos = 0;
    }
    UInt32 peek() const {
        if (buf - begin < 4)
            throw InvalidLzms{};
        return GetUi32(buf - 4) << bitPos;
    }
    UInt32 read32(unsigned n) {
        if (!n)
            return 0;
        if (n > 30 || buf - begin < (n + bitPos > 32 ? 5 : 4))
            throw InvalidLzms{};
        unsigned mask = (1u << n) - 1;
        n += bitPos;
        const Byte* b = buf;
        UInt32 v = GetUi32(b - 4);
        if (n > 32) {
            v <<= (n - 32);
            v |= (UInt32)b[-5] >> (40 - n);
        } else
            v >>= (32 - n);
        buf = b - (n >> 3);
        bitPos = n & 7;
        return v & mask;
    }
};

// Scalar x86 postfilter retained from the upstream algorithm reference.
static const Int32 k_x86_WindowSize = 65535;
static const Int32 k_x86_TransOffset = 1023;

static const size_t k_x86_HistorySize = 1 << 16;

static void x86_Filter(Byte* data, UInt32 size, Int32* history) {
    if (size <= 17)
        return;

    Byte isCode[256];
    memset(isCode, 0, 256);
    isCode[0x48] = 1;
    isCode[0x4C] = 1;
    isCode[0xE8] = 1;
    isCode[0xE9] = 1;
    isCode[0xF0] = 1;
    isCode[0xFF] = 1;

    {
        for (size_t i = 0; i < k_x86_HistorySize; i++)
            history[i] = -(Int32)k_x86_WindowSize - 1;
    }

    size -= 16;
    const unsigned kSave = 6;
    const Byte savedByte = data[(size_t)size + kSave];
    data[(size_t)size + kSave] = 0xE8;
    Int32 last_x86_pos = -k_x86_TransOffset - 1;

    // first byte is ignored
    Int32 i = 0;

    for (;;) {
        Byte* p = data + (UInt32)i;

        for (;;) {
            if (isCode[*(++p)])
                break;
            if (isCode[*(++p)])
                break;
        }

        i = (Int32)(p - data);
        if ((UInt32)i >= size)
            break;

        UInt32 codeLen;

        Int32 maxTransOffset = k_x86_TransOffset;

        const Byte b = p[0];

        if ((b & 0x80) == 0) // REX (0x48 or 0x4c)
        {
            const unsigned b2 = p[2] - 0x5; // [RIP + disp32]
            if (b2 & 0x7)
                continue;
            if (p[1] != 0x8d) // LEA
            {
                if (p[1] != 0x8b || b != 0x48 || (b2 & 0xf7))
                    continue;
                // MOV RAX / RCX, [RIP + disp32]
            }
            codeLen = 3;
        } else if (b == 0xE8) {
            // CALL
            codeLen = 1;
            maxTransOffset /= 2;
        } else if (b == 0xE9) {
            // JUMP
            i += 4;
            continue;
        } else if (b == 0xF0) {
            if (p[1] != 0x83 || p[2] != 0x05)
                continue;
            // LOCK ADD [RIP + disp32], imm8
            // LOCK ADD [disp32], imm8
            codeLen = 3;
        } else
        // if (b == 0xFF)
        {
            if (p[1] != 0x15)
                continue;
            // CALL [RIP + disp32];
            // CALL [disp32];
            codeLen = 2;
        }

        Int32* target;
        {
            Byte* p2 = p + codeLen;
            UInt32 n = GetUi32(p2);
            if (i - last_x86_pos <= maxTransOffset) {
                n = (UInt32)((Int32)n - i);
                SetUi32(p2, n);
            }
            target = history + (((UInt32)i + n) & 0xFFFF);
        }

        i += (Int32)(codeLen + sizeof(UInt32) - 1);

        if (i - *target <= k_x86_WindowSize)
            last_x86_pos = i;
        *target = i;
    }

    data[(size_t)size + kSave] = savedByte;
}

class LzmsDecoder : public ICoder {
  public:
    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64> outSize, IProgress*) -> VoidResult override {
        if (!outSize || *outSize > UINT32_MAX || *outSize > SIZE_MAX)
            return ErrorCode::InvalidArg;
        try {
            std::vector<Byte> inData;
            Byte b[65536];
            for (;;) {
                auto r = inStream.read(b, sizeof(b));
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (!n)
                    break;
                inData.insert(inData.end(), b, b + n);
            }
            if (inData.size() < 8 || (inData.size() & 1))
                return ErrorCode::DataError;

            SizeT outSz = (SizeT)*outSize;
            std::vector<Byte> dst(outSz);
            SizeT pos = 0;

            RangeDec rc;
            if (!rc.init(inData.data(), inData.size()))
                return ErrorCode::DataError;
            BitReader bs;
            bs.init(inData.data(), inData.size());

            // Init recent offsets
            UInt32 reps[kNumReps + 1];
            for (unsigned i = 0; i <= kNumReps; i++)
                reps[i] = i + 1;
            UInt64 deltaReps[kNumReps + 1];
            for (unsigned i = 0; i <= kNumReps; i++)
                deltaReps[i] = i + 1;

            // Init probability states
            UInt32 mainSt = 0, matchSt = 0;
            UInt32 lzRepSt[kNumReps] = {}, deltaRepSt[kNumReps] = {};
            ProbEntry mainP[kNumMainProbs];
            for (auto& p : mainP)
                p.init();
            ProbEntry matchP[kNumMatchProbs];
            for (auto& p : matchP)
                p.init();
            ProbEntry lzRepP[kNumReps][kNumRepProbs];
            for (auto& a : lzRepP)
                for (auto& p : a)
                    p.init();
            ProbEntry deltaRepP[kNumReps][kNumRepProbs];
            for (auto& a : deltaRepP)
                for (auto& p : a)
                    p.init();

            AdHuffDec<kNumLitSyms, 1024, 9> litDec;
            litDec.init();
            AdHuffDec<kNumLenSyms, 512, 8> lenDec;
            lenDec.init();
            AdHuffDec<kNumPowerSyms, 512, 6> powDec;
            powDec.init();
            unsigned posSymbols = 2;
            while (posSymbols < kNumPosSyms && outSz > g_posBases[posSymbols])
                ++posSymbols;
            AdHuffDec<kNumPosSyms, 1024, 9> posDec;
            posDec.init(posSymbols);
            AdHuffDec<kNumPosSyms, 1024, 9> deltaDec;
            deltaDec.init(posSymbols);

            unsigned prevType = 0;

            while (pos < outSz) {
                if (bs.buf < rc.cur)
                    return ErrorCode::DataError;
                if (rc.decode(&mainSt, kNumMainProbs, mainP) == 0) {
                    // Literal
                    UInt32 val = bs.peek();
                    unsigned used;
                    UInt32 n = litDec.decode(val >> (32 - kHuffBits), &used);
                    bs.bitPos += used;
                    bs.buf -= bs.bitPos >> 3;
                    bs.bitPos &= 7;
                    litDec.freqs[n]++;
                    if (--litDec.rebuildRem == 0)
                        litDec.rebuild();
                    if (pos >= outSz)
                        return ErrorCode::DataError;
                    dst[pos++] = (Byte)n;
                    prevType = 0;
                } else if (rc.decode(&matchSt, kNumMatchProbs, matchP) == 0) {
                    // Normal LZ match
                    UInt32 dist;
                    if (rc.decode(&lzRepSt[0], kNumRepProbs, lzRepP[0]) == 0) {
                        UInt32 val = bs.peek();
                        unsigned used;
                        UInt32 n = posDec.decode(val >> (32 - kHuffBits), &used);
                        bs.bitPos += used;
                        bs.buf -= bs.bitPos >> 3;
                        bs.bitPos &= 7;
                        posDec.freqs[n]++;
                        if (--posDec.rebuildRem == 0)
                            posDec.rebuild();
                        unsigned nb = g_posBits[n];
                        dist = g_posBases[n] + bs.read32(nb);
                        reps[3] = reps[2];
                        reps[2] = reps[1];
                        reps[1] = reps[0];
                        reps[0] = dist;
                    } else {
                        if (rc.decode(&lzRepSt[1], kNumRepProbs, lzRepP[1]) == 0) {
                            if (prevType != 1)
                                dist = reps[0];
                            else {
                                dist = reps[1];
                                reps[1] = reps[0];
                                reps[0] = dist;
                            }
                        } else if (rc.decode(&lzRepSt[2], kNumRepProbs, lzRepP[2]) == 0) {
                            if (prevType != 1) {
                                dist = reps[1];
                                reps[1] = reps[0];
                                reps[0] = dist;
                            } else {
                                dist = reps[2];
                                reps[2] = reps[1];
                                reps[1] = reps[0];
                                reps[0] = dist;
                            }
                        } else {
                            if (prevType != 1) {
                                dist = reps[2];
                                reps[2] = reps[1];
                                reps[1] = reps[0];
                                reps[0] = dist;
                            } else {
                                dist = reps[3];
                                reps[3] = reps[2];
                                reps[2] = reps[1];
                                reps[1] = reps[0];
                                reps[0] = dist;
                            }
                        }
                    }
                    UInt32 val = bs.peek();
                    unsigned used;
                    UInt32 lenSlot = lenDec.decode(val >> (32 - kHuffBits), &used);
                    bs.bitPos += used;
                    bs.buf -= bs.bitPos >> 3;
                    bs.bitPos &= 7;
                    lenDec.freqs[lenSlot]++;
                    if (--lenDec.rebuildRem == 0)
                        lenDec.rebuild();
                    UInt32 len = g_lenBases[lenSlot] + bs.read32(kLenBits[lenSlot]);
                    if (len > outSz - pos || dist > pos)
                        return ErrorCode::DataError;
                    Byte* d = dst.data() + pos;
                    const Byte* s = d - dist;
                    pos += len;
                    do {
                        *d++ = *s++;
                    } while (--len);
                    prevType = 1;
                } else {
                    // Delta match
                    UInt64 distance;
                    UInt32 dist32;
                    if (rc.decode(&deltaRepSt[0], kNumRepProbs, deltaRepP[0]) == 0) {
                        UInt32 val = bs.peek();
                        unsigned used;
                        UInt32 pow = powDec.decode(val >> (32 - kHuffBits), &used);
                        bs.bitPos += used;
                        bs.buf -= bs.bitPos >> 3;
                        bs.bitPos &= 7;
                        powDec.freqs[pow]++;
                        if (--powDec.rebuildRem == 0)
                            powDec.rebuild();
                        val = bs.peek();
                        UInt32 n = deltaDec.decode(val >> (32 - kHuffBits), &used);
                        bs.bitPos += used;
                        bs.buf -= bs.bitPos >> 3;
                        bs.bitPos &= 7;
                        deltaDec.freqs[n]++;
                        if (--deltaDec.rebuildRem == 0)
                            deltaDec.rebuild();
                        unsigned nb = g_posBits[n];
                        dist32 = g_posBases[n] + bs.read32(nb);
                        distance = ((UInt64)pow << 32) | dist32;
                        deltaReps[3] = deltaReps[2];
                        deltaReps[2] = deltaReps[1];
                        deltaReps[1] = deltaReps[0];
                        deltaReps[0] = distance;
                    } else {
                        if (rc.decode(&deltaRepSt[1], kNumRepProbs, deltaRepP[1]) == 0) {
                            if (prevType != 2)
                                distance = deltaReps[0];
                            else {
                                distance = deltaReps[1];
                                deltaReps[1] = deltaReps[0];
                                deltaReps[0] = distance;
                            }
                        } else if (rc.decode(&deltaRepSt[2], kNumRepProbs, deltaRepP[2]) == 0) {
                            if (prevType != 2) {
                                distance = deltaReps[1];
                                deltaReps[1] = deltaReps[0];
                                deltaReps[0] = distance;
                            } else {
                                distance = deltaReps[2];
                                deltaReps[2] = deltaReps[1];
                                deltaReps[1] = deltaReps[0];
                                deltaReps[0] = distance;
                            }
                        } else {
                            if (prevType != 2) {
                                distance = deltaReps[2];
                                deltaReps[2] = deltaReps[1];
                                deltaReps[1] = deltaReps[0];
                                deltaReps[0] = distance;
                            } else {
                                distance = deltaReps[3];
                                deltaReps[3] = deltaReps[2];
                                deltaReps[2] = deltaReps[1];
                                deltaReps[1] = deltaReps[0];
                                deltaReps[0] = distance;
                            }
                        }
                        dist32 = (UInt32)deltaReps[0] & 0xFFFFFFFF;
                    }
                    UInt32 power = (UInt32)(deltaReps[0] >> 32);
                    UInt32 d = dist32 << power;
                    UInt32 val = bs.peek();
                    unsigned used;
                    UInt32 lenSlot = lenDec.decode(val >> (32 - kHuffBits), &used);
                    bs.bitPos += used;
                    bs.buf -= bs.bitPos >> 3;
                    bs.bitPos &= 7;
                    lenDec.freqs[lenSlot]++;
                    if (--lenDec.rebuildRem == 0)
                        lenDec.rebuild();
                    UInt32 len = g_lenBases[lenSlot] + bs.read32(kLenBits[lenSlot]);
                    SizeT span = (SizeT)1 << power;
                    if (len > outSz - pos || (UInt64)d + span > pos)
                        return ErrorCode::DataError;
                    Byte* dest = dst.data() + pos - span;
                    const Byte* src = dest - d;
                    pos += len;
                    do {
                        *(dest + span) = (Byte)(*(dest) + *(src + span) - *(src));
                        src++;
                        dest++;
                    } while (--len);
                    prevType = 2;
                }
            }
            rc.normalize();
            if (rc.code || rc.cur > bs.buf || (rc.cur == bs.buf && bs.bitPos))
                return ErrorCode::DataError;
            std::vector<Int32> history(k_x86_HistorySize);
            x86_Filter(dst.data(), (UInt32)pos, history.data());
            dst.resize(pos);
            if (!dst.empty())
                Z7_TRY(outStream.writeExact(dst.data(), dst.size()));
            return {};
        } catch (const InvalidLzms&) { return ErrorCode::DataError; }
    }
};

static struct LzmsDecoderReg {
    LzmsDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40206, "LZMS", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<LzmsDecoder>(); }, nullptr);
    }
} g_lzmsDecoderReg;

} // anonymous namespace
} // namespace lib7z::codec
