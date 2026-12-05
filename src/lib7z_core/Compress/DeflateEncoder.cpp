// DeflateEncoder.cpp -- Deflate encoder (RFC 1951): stored + fixed + dynamic Huffman
// Method ID: 0x40108

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "HuffEnc.h"

#include <algorithm>
#include <cstring>
#include <vector>
#include "../BoundedWorkers.h"
#include <chrono>
#include <atomic>
#include <deque>
#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace lib7z::codec {

static constexpr unsigned kMinMatch = 3, kMaxMatch = 258;
static constexpr unsigned kWinSize = 32768;
static constexpr unsigned kHashBits = 15, kHashSize = 1u << kHashBits;

// ================================================================
// BitWriter -- LSB-first per RFC 1951
// ================================================================
struct BW {
    Byte* _out;
    UInt64 _b = 0;
    unsigned _n = 0;
    explicit BW(Byte* out) : _out(out) {}
    void w(unsigned v, unsigned n) {
        _b |= (UInt64)v << _n;
        _n += n;
        if (_n >= 32) {
            const UInt32 word = static_cast<UInt32>(_b);
            for (unsigned i = 0; i < 4; ++i) _out[i] = Byte(word >> (8 * i));
            _out += 4; _b >>= 32; _n -= 32;
        }
    }
    void fl() {
        while (_n) {
            *_out++ = Byte(_b); _b >>= 8;
            _n = _n > 8 ? _n - 8 : 0;
        }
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

struct CodeTables {
    UInt16 length[259]{}, lengthExtra[259]{}, distance[32769]{}, distanceExtra[32769]{};
    UInt16 fixed[288]{};
    CodeTables() {
        for (unsigned n = 3; n <= 258; ++n) {
            unsigned i = 0;
            while (i < 28 && n >= kLBase[i + 1]) ++i;
            length[n] = UInt16(i + 257); lengthExtra[n] = UInt16(n - kLBase[i]);
        }
        for (unsigned n = 1; n <= 32768; ++n) {
            unsigned i = 0;
            while (i < 29 && n >= kDBase[i + 1]) ++i;
            distance[n] = UInt16(i); distanceExtra[n] = UInt16(n - kDBase[i]);
        }
        for (unsigned n = 0; n < 288; ++n)
            fixed[n] = UInt16(n <= 143 ? rev(0x30+n,8) : n <= 255 ? rev(0x190+n-144,9) :
                                  n <= 279 ? rev(n-256,7) : rev(0xC0+n-280,8));
    }
};
static const CodeTables tables;
static unsigned lenCode(unsigned n, unsigned& ex) { ex = tables.lengthExtra[n]; return tables.length[n]; }
static unsigned distCode(unsigned n, unsigned& ex) { ex = tables.distanceExtra[n]; return tables.distance[n]; }
static unsigned fixLitLen(unsigned s) { return s <= 143 ? 8 : s <= 255 ? 9 : s <= 279 ? 7 : 8; }
static unsigned fixLitCode(unsigned s) { return tables.fixed[s]; }

// ================================================================
// LZ event
// ================================================================
struct Ev {
    UInt16 s;
    UInt16 lx;
    UInt16 ds;
    UInt16 dx;
};

class DeflateEncoder : public ICoder {
    Int32 _head[kHashSize];
    Int32 _prev[kWinSize];
    unsigned _level = 5;
    unsigned _maxChain = 32;
    UInt32 _threads = 1;

    Int32 insertPosition(const Byte* data, SizeT pos, SizeT size) {
        if (size - pos < kMinMatch)
            return -1;
        unsigned hash;
        if (_level <= 2 && size - pos >= 4) {
            UInt32 word; std::memcpy(&word, data + pos, 4);
            hash = (word * 2654435761u) >> (32 - kHashBits);
        } else
            hash = ((unsigned(data[pos]) << 10) ^ (unsigned(data[pos + 1]) << 5) ^ data[pos + 2]) & (kHashSize - 1);
        const Int32 previous = _head[hash];
        _prev[pos & (kWinSize - 1)] = previous;
        _head[hash] = static_cast<Int32>(pos);
        return previous;
    }

    unsigned findMatch(const Byte* d, SizeT pos, SizeT size, unsigned* bd) {
        Int32 candidate = insertPosition(d, pos, size);
        const unsigned maximum = static_cast<unsigned>(std::min<SizeT>(kMaxMatch, size - pos));
        unsigned bl = 0;
        for (unsigned chain = 0; chain < _maxChain && candidate >= 0; ++chain) {
            SizeT previous = (SizeT)candidate;
            if (previous >= pos || pos - previous > kWinSize)
                break;
            if (d[previous + bl] == d[pos + bl]) {
                unsigned length = 0;
                while (length + 8 <= maximum) {
                    UInt64 x, y; std::memcpy(&x, d + pos + length, 8); std::memcpy(&y, d + previous + length, 8);
                    const UInt64 diff = x ^ y;
                    if (diff) {
#if defined(_MSC_VER) && defined(_M_X64)
                        unsigned long bit; _BitScanForward64(&bit, diff); length += bit / 8;
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
                        length += unsigned(__builtin_ctzll(diff)) / 8;
#else
                        while (d[pos + length] == d[previous + length]) ++length;
#endif
                        break;
                    }
                    length += 8;
                }
                while (length < maximum && d[pos + length] == d[previous + length]) ++length;
                if (length > bl) {
                    bl = length;
                    *bd = (unsigned)(pos - previous);
                }
                if (bl == maximum || bl >= (_level <= 2 ? 32u : _level <= 5 ? 128u : 258u))
                    break;
            }
            // Inserting pos reused this ring entry at the oldest valid match.
            if (pos - previous == kWinSize)
                break;
            candidate = _prev[previous & (kWinSize - 1)];
        }
        return bl >= kMinMatch ? bl : 0;
    }

  public:
    DeflateEncoder() { std::memset(_head, 0xFF, sizeof(_head)); }
    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        if (count && !props)
            return ErrorCode::InvalidArg;
        unsigned level = _level;
        UInt32 threads = _threads;
        for (SizeT i = 0; i < count; ++i) {
            if (props[i].id == CoderPropID::Level) {
                const auto* value = std::get_if<UInt32>(&props[i].value);
                if (!value || *value > 9)
                    return ErrorCode::InvalidArg;
                level = *value;
            } else if (props[i].id == CoderPropID::NumThreads) {
                const auto* value = std::get_if<UInt32>(&props[i].value);
                if (!value || !*value) return ErrorCode::InvalidArg;
                threads = std::min(*value, UInt32{8});
            }
        }
        _level = level;
        _maxChain = level <= 1 ? 2 : level <= 2 ? 4 : level <= 3 ? 16 : level <= 5 ? 32 : level <= 7 ? 128 : 256;
        _threads = threads;
        return {};
    }

    auto setNumThreads(UInt32 count) -> VoidResult override {
        if (!count) return ErrorCode::InvalidArg;
        _threads = std::min(count, UInt32{8}); return {};
    }

  private:
    auto encodeChunk(const std::vector<Byte>& data, SizeT history, bool last, std::vector<Byte>& output,
                     IProgress* progress) -> VoidResult {
        const SizeT total = data.size() - history;
        UInt64 bits = 0; unsigned pending = 0;
        auto report = [&] { return !progress || progress->onProgress(nullptr, nullptr); };
        auto writeStored = [&] {
            SizeT p = history;
            do {
                const unsigned count = unsigned(std::min<SizeT>(65535, data.size() - p));
                const unsigned complement = count ^ 65535;
                output.push_back(Byte(last && p + count == data.size()));
                output.push_back(Byte(count)); output.push_back(Byte(count >> 8));
                output.push_back(Byte(complement)); output.push_back(Byte(complement >> 8));
                output.insert(output.end(), data.begin() + p, data.begin() + p + count);
                p += count;
            } while (p < data.size());
        };
            if (!total) { writeStored(); return {}; }
            if (_level == 0) {
                writeStored();
                return {};
            }
            std::memset(_head, 0xFF, sizeof(_head));
            const SizeT end = data.size();
            for (SizeT q = 0; q < history; ++q) insertPosition(data.data(), q, end);
            const SizeT storedSize = total + 5 * ((total + 65534) / 65535);

            // === Dynamic Huffman block ===
            UInt32 lf[286] = {}, df[30] = {};
            std::vector<Ev> ev;
            ev.reserve(total + 1);
            SizeT p = history;
            unsigned misses = 0;
            SizeT nextProgress = p;
            bool cached = false;
            unsigned cachedLength = 0, cachedDistance = 0;
            while (p < end) {
                if (p >= nextProgress) {
                    if (!report())
                        return ErrorCode::ProgressAbort;
                    nextProgress = p + 4096;
                }
                unsigned bd = cached ? cachedDistance : 0;
                const unsigned ml = cached ? cachedLength : findMatch(data.data(), p, end, &bd);
                cached = false;
                bool nextInserted = false;
                if (_level >= 4 && ml >= kMinMatch && ml < 32 && end - p > kMinMatch) {
                    cachedDistance = 0;
                    cachedLength = findMatch(data.data(), p + 1, end, &cachedDistance);
                    nextInserted = true;
                    if (cachedLength > ml) {
                        ++lf[data[p]];
                        ev.push_back({data[p], 0, 0, 0});
                        ++p;
                        cached = true;
                        continue;
                    }
                }
                if (ml >= kMinMatch) {
                    unsigned lx, dx;
                    const unsigned ls = lenCode(ml, lx), ds = distCode(bd, dx);
                    ++lf[ls];
                    ++df[ds];
                    ev.push_back({UInt16(ls), UInt16(lx), UInt16(ds), UInt16(dx)});
                    misses = 0;
                    // Keep every consumed position available to future matches.
                    // A lazy lookahead has already inserted p + 1.
                    for (SizeT q = p + (nextInserted ? 2 : 1); q < p + ml; ++q)
                        insertPosition(data.data(), q, end);
                    p += ml;
                } else {
                    ++lf[data[p]];
                    ev.push_back({data[p], 0, 0, 0});
                    ++p;
                    if (_level <= 2) {
                        const SizeT skip = std::min<SizeT>(std::min(++misses >> 5, 32u), end - p);
                        for (SizeT q = 0; q < skip; ++q) {
                            ++lf[data[p]]; ev.push_back({data[p], 0, 0, 0}); ++p;
                        }
                    }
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

            // Count exact bits, including headers, extra bits and byte padding.
            // Preserve the old byte-size tie order: stored, fixed, then dynamic.
            UInt64 dynamicBits = 17 + 3 * mC;
            UInt64 fixedBits = 3;
            for (unsigned s = 0; s < 286; ++s) {
                const unsigned extra = s >= 257 ? kLExt[s - 257] : 0;
                dynamicBits += UInt64{lf[s]} * (ll[s] + extra);
                fixedBits += UInt64{lf[s]} * (fixLitLen(s) + extra);
            }
            for (unsigned s = 0; s < 30; ++s) {
                dynamicBits += UInt64{df[s]} * (dl[s] + kDExt[s]);
                fixedBits += UInt64{df[s]} * (5 + kDExt[s]);
            }
            for (unsigned s = 0; s < 19; ++s)
                dynamicBits += UInt64{cf[s]} * cll[s];
            dynamicBits += UInt64{cf[16]} * 2 + UInt64{cf[17]} * 3 + UInt64{cf[18]} * 7;
            const SizeT dynamicSize = static_cast<SizeT>((dynamicBits + 7) / 8);
            const SizeT fixedSize = static_cast<SizeT>((fixedBits + 7) / 8);
            const bool useDynamic = dynamicSize < fixedSize && dynamicSize < storedSize;
            if (!useDynamic && fixedSize >= storedSize) {
                writeStored();
                return {};
            }

            // Reverse each code once, then emit only the selected bitstream into
            // one exactly sized allocation. The match decisions are unchanged.
            if (useDynamic) {
                for (unsigned s = 0; s < mL; ++s)
                    lc[s] = rev(lc[s], ll[s]);
                for (unsigned s = 0; s < mD; ++s)
                    dc[s] = rev(dc[s], dl[s]);
                for (unsigned s = 0; s < 19; ++s)
                    clc[s] = rev(clc[s], cll[s]);
            } else {
                for (unsigned s = 0; s < 286; ++s) {
                    ll[s] = static_cast<Byte>(fixLitLen(s));
                    lc[s] = fixLitCode(s);
                }
                for (unsigned s = 0; s < 30; ++s) {
                    dl[s] = 5;
                    dc[s] = rev(s, 5);
                }
            }
            output.resize((useDynamic ? dynamicSize : fixedSize) + 16);
            BW bw(output.data());
            bw._b = bits;
            bw._n = pending;
            bw.w(last ? 1 : 0, 1);
            bw.w(useDynamic ? 2 : 1, 2);
            if (useDynamic) {
                bw.w(mL - 257, 5);
                bw.w(mD - 1, 5);
                bw.w(mC - 4, 4);
                for (unsigned i = 0; i < mC; ++i)
                    bw.w(cll[kCLOrd[i]], 3);
                for (SizeT i = 0; i < rle.size();) {
                    const Byte symbol = rle[i++];
                    bw.w(clc[symbol], cll[symbol]);
                    if (symbol == 16)
                        bw.w(rle[i++], 2);
                    else if (symbol == 17)
                        bw.w(rle[i++], 3);
                    else if (symbol == 18)
                        bw.w(rle[i++], 7);
                }
            }
            SizeT eventCount = 0;
            for (const auto& event : ev) {
                if ((eventCount++ & 4095) == 0 && !report())
                    return ErrorCode::ProgressAbort;
                bw.w(lc[event.s], ll[event.s]);
                if (event.s >= 257) {
                    bw.w(event.lx, kLExt[event.s - 257]);
                    bw.w(dc[event.ds], dl[event.ds]);
                    bw.w(event.dx, kDExt[event.ds]);
                }
            }
            if (!last) {
                bw.w(0, 3); bw.fl();
                bw.w(0, 16); bw.w(65535, 16);
            }
            bw.fl();
            bits = bw._b;
            pending = bw._n;
            output.resize(static_cast<SizeT>(bw._out - output.data()));
            return {};

    }

  public:
    auto code(io::SequentialReader& in, io::SequentialWriter& out, std::optional<UInt64>, std::optional<UInt64>,
              IProgress* progress) -> VoidResult override {
        constexpr SizeT blockSize = 256 * 1024;
        struct Job { std::vector<Byte> data, output; SizeT history = 0; VoidResult result; std::future<void> done; };
        // Only the caller touches streams and callbacks. At most 2 jobs per worker are retained.
        std::atomic<bool> stop{false};
        class Cancel : public IProgress {
            std::atomic<bool>& flag;
          public:
            explicit Cancel(std::atomic<bool>& f) : flag(f) {}
            bool onProgress(const UInt64*, const UInt64*) override { return !flag.load(std::memory_order_relaxed); }
        } cancel(stop);
        struct StopOnExit { std::atomic<bool>& flag; ~StopOnExit() { flag = true; } };
        std::deque<std::shared_ptr<Job>> jobs;
        BoundedWorkers workers(_threads > 1 ? _threads : 0);
        StopOnExit guard{stop}; // cancel before pool joins, keeping job storage alive
        std::vector<Byte> history;
        UInt64 inputBytes = 0, outputBytes = 0;
        bool eof = false;
        do {
            while (!eof && jobs.size() < _threads * 2) {
                if (progress && !progress->onProgress(&inputBytes, &outputBytes)) return ErrorCode::ProgressAbort;
                auto job = std::make_shared<Job>();
                job->history = history.size(); job->data = history;
                job->data.resize(job->history + blockSize);
                SizeT used = job->history;
                while (used < job->data.size()) {
                    auto r = in.read(job->data.data() + used, job->data.size() - used);
                    if (!r) return r.error();
                    if (!*r) { eof = true; break; }
                    used += *r;
                }
                job->data.resize(used);
                history.assign(job->data.end() - std::min<SizeT>(32768, used), job->data.end());
                const bool last = eof;
                auto run = [job, last, this, &cancel]() mutable {
                    // The future retains this callable. Break its ownership of Job
                    // before encoding so cancellation and exceptions cannot leave a cycle.
                    auto activeJob = std::move(job);
                    auto encoder = std::make_unique<DeflateEncoder>();
                    encoder->_level = _level; encoder->_maxChain = _maxChain;
                    activeJob->result = encoder->encodeChunk(activeJob->data, activeJob->history, last, activeJob->output, &cancel);
                };
                if (_threads > 1) job->done = workers.submit(std::move(run));
                else run();
                jobs.push_back(std::move(job));
            }
            auto job = jobs.front();
            if (job->done.valid()) {
                while (job->done.wait_for(std::chrono::milliseconds(10)) != std::future_status::ready)
                    if (progress && !progress->onProgress(&inputBytes, &outputBytes)) return ErrorCode::ProgressAbort;
                job->done.get();
            }
            Z7_TRY(job->result);
            Z7_TRY(out.writeExact(job->output.data(), job->output.size()));
            inputBytes += job->data.size() - job->history; outputBytes += job->output.size();
            jobs.pop_front();
            if (progress && !progress->onProgress(&inputBytes, &outputBytes)) return ErrorCode::ProgressAbort;
        } while (!eof || !jobs.empty());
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
