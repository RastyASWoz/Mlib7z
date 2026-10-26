// DeflateEncoder.cpp -- Deflate encoder (RFC 1951): stored + fixed + dynamic Huffman
// Method ID: 0x40108

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "HuffEnc.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace lib7z::codec {

static constexpr unsigned kMinMatch = 3, kMaxMatch = 258;
static constexpr unsigned kWinSize = 32768;
static constexpr unsigned kHashBits = 15, kHashSize = 1u << kHashBits;

// ================================================================
// BitWriter -- LSB-first per RFC 1951
// ================================================================
struct BW {
    std::vector<Byte>& _o;
    UInt64 _b;
    unsigned _n;
    BW(std::vector<Byte>& o) : _o(o), _b(0), _n(0) {}
    void w(unsigned v, unsigned n) {
        _b |= (UInt64)v << _n;
        _n += n;
        while (_n >= 8) {
            _o.push_back((Byte)_b);
            _b >>= 8;
            _n -= 8;
        }
    }
    void fl() {
        if (_n) {
            _o.push_back((Byte)_b);
            _b = 0;
            _n = 0;
        }
    }
    void al() {
        if (_n & 7) {
            _n = (_n + 7) & ~7u;
        }
        fl();
    }
};

static unsigned rev(unsigned v, unsigned n) {
    unsigned r = 0;
    for (unsigned i = 0; i < n; i++) {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    return r;
}

// ================================================================
// LZ77 tables
// ================================================================
static constexpr unsigned kLBase[] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                      31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static constexpr unsigned kLExt[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                     2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static constexpr unsigned kDBase[] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                      33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                      1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static constexpr unsigned kDExt[] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                     6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static constexpr unsigned kCLOrd[] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

static unsigned lenCode(unsigned len, unsigned& ex) {
    for (unsigned i = 0; i < 29; i++) {
        unsigned b = kLBase[i], e = kLExt[i];
        if (len < b + (1u << e)) {
            ex = len - b;
            return i + 257;
        }
    }
    ex = 0;
    return 285;
}
static unsigned distCode(unsigned d, unsigned& ex) {
    for (unsigned i = 0; i < 30; i++) {
        unsigned b = kDBase[i], e = kDExt[i];
        if (d <= b + (1u << e) - 1) {
            ex = d - b;
            return i;
        }
    }
    ex = 0;
    return 29;
}

// Fixed Huffman codes
static unsigned fixLitLen(unsigned s) {
    return s <= 143 ? 8 : s <= 255 ? 9 : s <= 279 ? 7 : 8;
}
static unsigned fixLitCode(unsigned s) {
    if (s <= 143)
        return rev(0x30 + s, 8);
    if (s <= 255)
        return rev(0x190 + s - 144, 9);
    if (s <= 279)
        return rev(s - 256, 7);
    return rev(0xC0 + s - 280, 8);
}

// ================================================================
// LZ event
// ================================================================
struct Ev {
    unsigned s;
    unsigned lx;
    unsigned ds;
    unsigned dx;
};

class DeflateEncoder : public ICoder {
    Int32 _head[kHashSize];
    Int32 _prev[kWinSize];

    unsigned findMatch(const Byte* d, SizeT pos, SizeT size, unsigned* bd) {
        if (pos + kMinMatch > size)
            return 0;
        unsigned h = ((unsigned)d[pos] << 10) ^ ((unsigned)d[pos + 1] << 5) ^ d[pos + 2];
        h &= kHashSize - 1;
        Int32 candidate = _head[h];
        _prev[pos & (kWinSize - 1)] = candidate;
        _head[h] = (Int32)pos;
        unsigned bl = 0;
        for (unsigned chain = 0; chain < 128 && candidate >= 0; ++chain) {
            SizeT previous = (SizeT)candidate;
            if (previous >= pos || pos - previous > kWinSize)
                break;
            unsigned maximum = (unsigned)std::min<SizeT>(kMaxMatch, size - pos);
            unsigned length = 0;
            while (length < maximum && d[pos + length] == d[previous + length])
                ++length;
            if (length > bl) {
                bl = length;
                *bd = (unsigned)(pos - previous);
            }
            if (bl == maximum)
                break;
            candidate = _prev[previous & (kWinSize - 1)];
        }
        return bl >= kMinMatch ? bl : 0;
    }

  public:
    DeflateEncoder() { std::memset(_head, 0xFF, sizeof(_head)); }
    auto setProperties(const CoderProperty*, SizeT) -> VoidResult override { return {}; }

    auto code(io::SequentialReader& in, io::SequentialWriter& out, std::optional<UInt64>, std::optional<UInt64>,
              IProgress* progress) -> VoidResult override {
        std::vector<Byte> data;
        Byte b[65536];
        for (;;) {
            auto r = in.read(b, sizeof(b));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (!n)
                break;
            data.insert(data.end(), b, b + n);
        }
        if (data.empty()) {
            const Byte empty[] = {3, 0};
            return out.writeExact(empty, sizeof(empty));
        }

        std::memset(_head, 0xFF, sizeof(_head));
        std::vector<Byte> output;
        SizeT pos = 0, total = data.size();
        auto report = [&]() { return !progress || progress->onProgress(nullptr, nullptr); };

        while (pos < total) {
            SizeT end = total;
            bool last = true;

            // === Build stored block for comparison ===
            std::vector<Byte> sto;
            {
                BW bw(sto);
                for (SizeT start = pos; start < end;) {
                    if (!report())
                        return ErrorCode::ProgressAbort;
                    SizeT count = std::min<SizeT>(65535, end - start);
                    bw.w(start + count == end ? 1 : 0, 1);
                    bw.w(0, 2);
                    bw.al();
                    bw.w((unsigned)count, 16);
                    bw.w((unsigned)(count ^ 65535), 16);
                    for (SizeT i = 0; i < count; ++i)
                        bw.w(data[start + i], 8);
                    start += count;
                }
                bw.fl();
            }

            // === Dynamic Huffman block ===
            UInt32 lf[286] = {}, df[30] = {};
            std::vector<Ev> ev;
            SizeT p = pos;
            SizeT nextProgress = p;
            while (p < end) {
                if (p >= nextProgress) {
                    if (!report())
                        return ErrorCode::ProgressAbort;
                    nextProgress = p + 4096;
                }
                unsigned bd = 0, ml = findMatch(data.data(), p, end, &bd);
                if (ml >= kMinMatch && bd > 0 && bd <= 32768) {
                    unsigned lx, dx, ls = lenCode(ml, lx), ds = distCode(bd, dx);
                    lf[ls]++;
                    df[ds]++;
                    ev.push_back({ls, lx, ds, dx});
                    p += ml;
                } else {
                    lf[data[p]]++;
                    ev.push_back({(unsigned)data[p], 0, 0, 0});
                    p++;
                }
            }
            lf[256]++;
            ev.push_back({256, 0, 0, 0});

            unsigned mL = 286;
            while (mL > 257 && lf[mL - 1] == 0)
                mL--;
            unsigned mD = 30;
            while (mD > 1 && df[mD - 1] == 0)
                mD--;

            Byte ll[286] = {}, dl[30] = {};
            UInt32 lc[286], dc[30];
            {
                UInt32 f[288] = {};
                for (unsigned i = 0; i < mL; i++)
                    f[i] = lf[i] ? lf[i] : 1;
                if (mL < 2) {
                    f[256] = 1;
                    f[0] = 1;
                    mL = 257;
                }
                Huffman_Generate(f, lc, ll, mL, 15);
            }
            {
                UInt32 f[32] = {};
                unsigned md = mD < 2 ? 2 : mD;
                for (unsigned i = 0; i < md; i++)
                    f[i] = df[i] ? df[i] : 1;
                if (mD < 2)
                    mD = 2;
                Huffman_Generate(f, dc, dl, mD, 15);
            }

            // RLE code lengths
            Byte al[318];
            unsigned ts = mL + mD;
            for (unsigned i = 0; i < mL; i++)
                al[i] = ll[i];
            for (unsigned i = 0; i < mD; i++)
                al[mL + i] = dl[i];

            std::vector<Byte> rle;
            UInt32 cf[19] = {};
            for (unsigned i = 0; i < ts;) {
                Byte ln = al[i];
                unsigned rn = 1, orig;
                while (i + rn < ts && al[i + rn] == ln && rn < 138)
                    rn++;
                orig = rn;
                if (ln == 0) {
                    if (rn >= 3 && rn <= 10) {
                        rle.push_back(17);
                        cf[17]++;
                        rle.push_back((Byte)(rn - 3));
                    } else if (rn >= 11) {
                        rle.push_back(18);
                        cf[18]++;
                        rle.push_back((Byte)(rn - 11));
                    } else {
                        for (unsigned r = 0; r < rn; r++) {
                            rle.push_back(0);
                            cf[0]++;
                        }
                    }
                } else {
                    rle.push_back(ln);
                    cf[ln]++;
                    rn--;
                    while (rn >= 3) {
                        unsigned rp = rn > 6 ? 6 : rn;
                        rle.push_back(16);
                        cf[16]++;
                        rle.push_back((Byte)(rp - 3));
                        rn -= rp;
                    }
                    for (unsigned r = 0; r < rn; r++) {
                        rle.push_back(ln);
                        cf[ln]++;
                    }
                }
                i += orig;
            }

            Byte cll[19] = {};
            UInt32 clc[19];
            unsigned mC = 19;
            {
                UInt32 f[19] = {};
                for (unsigned i = 0; i < mC; i++)
                    f[i] = cf[i] ? cf[i] : 1;
                Huffman_Generate(f, clc, cll, 19, 7);
                while (mC > 4 && cll[kCLOrd[mC - 1]] == 0)
                    mC--;
            }

            std::vector<Byte> dyn;
            BW bw(dyn);
            bw.w(last ? 1 : 0, 1);
            bw.w(2, 2); // BTYPE=dynamic
            bw.w(mL - 257, 5);
            bw.w(mD < 2 ? 0 : mD - 1, 5);
            bw.w(mC - 4, 4);
            for (unsigned i = 0; i < mC; i++)
                bw.w(cll[kCLOrd[i]], 3);

            for (SizeT i = 0; i < rle.size();) {
                Byte sb = rle[i++];
                bw.w(rev(clc[sb], cll[sb]), cll[sb]);
                if (sb == 16)
                    bw.w(rle[i++], 2);
                else if (sb == 17)
                    bw.w(rle[i++], 3);
                else if (sb == 18)
                    bw.w(rle[i++], 7);
            }

            SizeT eventCount = 0;
            for (auto& e : ev) {
                if ((eventCount++ & 4095) == 0 && !report())
                    return ErrorCode::ProgressAbort;
                if (ll[e.s])
                    bw.w(rev(lc[e.s], ll[e.s]), ll[e.s]);
                if (e.s == 256)
                    break;
                if (e.s >= 257) {
                    unsigned xi = e.s - 257;
                    if (kLExt[xi])
                        bw.w(e.lx, kLExt[xi]);
                    if (dl[e.ds])
                        bw.w(rev(dc[e.ds], dl[e.ds]), dl[e.ds]);
                    if (kDExt[e.ds])
                        bw.w(e.dx, kDExt[e.ds]);
                }
            }
            bw.fl();

            // === Fixed Huffman block ===
            std::vector<Byte> fix;
            {
                BW bw2(fix);
                bw2.w(1, 1);
                bw2.w(1, 2);
                for (const auto& event : ev) {
                    if ((eventCount++ & 4095) == 0 && !report())
                        return ErrorCode::ProgressAbort;
                    bw2.w(fixLitCode(event.s), fixLitLen(event.s));
                    if (event.s >= 257) {
                        bw2.w(event.lx, kLExt[event.s - 257]);
                        bw2.w(rev(event.ds, 5), 5);
                        bw2.w(event.dx, kDExt[event.ds]);
                    }
                }
                bw2.fl();
            }

            // Pick best
            if (dyn.size() < fix.size() && dyn.size() < sto.size())
                output.insert(output.end(), dyn.begin(), dyn.end());
            else if (fix.size() < sto.size())
                output.insert(output.end(), fix.begin(), fix.end());
            else
                output.insert(output.end(), sto.begin(), sto.end());
            pos = end;
            if (last)
                break;
        }

        Z7_TRY(out.writeExact(output.data(), output.size()));
        return {};
    }
};

static struct DeflateEncoderReg {
    DeflateEncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40108, "Deflate", 1, 1, false, true, false}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeflateEncoder>(); });
    }
} g_deflateEncReg;

} // namespace lib7z::codec
void __deflate_encoder_anchor() {}
