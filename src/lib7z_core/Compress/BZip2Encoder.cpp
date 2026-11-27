// BZip2Encoder.cpp -- BZip2 encoder (full implementation)
// Replaces: CPP/7zip/Compress/BZip2Encoder.cpp
// Pipeline: BWT -> MTF + zero-run encoding -> Huffman -> bitstream

#include "lib7z/codec/Coder.h"
#include "BZip2Internal.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "BwtSort.h"
#include "HuffEnc.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kBlockSizeMultMax = 9;
static constexpr UInt32 kBlockSizeStep = 100000;
static constexpr UInt32 kBlockSizeMax = kBlockSizeMultMax * kBlockSizeStep;
static constexpr unsigned kNumOrigBits = 24;
static constexpr unsigned kNumTablesBits = 3;
static constexpr unsigned kNumTablesMax = 6;
static constexpr unsigned kNumLevelsBits = 5;
static constexpr unsigned kMaxHuffmanLen = 20;
static constexpr unsigned kMaxAlphaSize = 258;
static constexpr unsigned kGroupSize = 50;
static constexpr unsigned kNumSelectorsBits = 15;
static constexpr unsigned kHuffEncMaxLen = 16; // Z7_HUFFMAN_LEN_MAX from HuffEnc.h
static constexpr unsigned kNumSelectorsMax = 18002; // 2 + kBlockSizeMax / kGroupSize

// ================================================================
// Bit writer (MSB-first, symmetrical to the decoder's BzBitReader)
// ================================================================
struct EncodedBlock {
    std::vector<Byte> bytes;
    Byte tailByte = 0;
    unsigned tailBits = 0;
    UInt32 crc = 0;
    UInt32 inputSize = 0;
};

class BzBitWriter {
    std::vector<Byte>& _buf;
    UInt64 _cache = 0;
    unsigned _bits = 0;
public:
    explicit BzBitWriter(std::vector<Byte>& buf) : _buf(buf) {}
    void write(unsigned n, UInt32 v) {
        if (!n) return;
        _cache = (_cache << n) | (UInt64(v) & ((UInt64(1) << n) - 1));
        _bits += n;
        if (_bits >= 32) {
            _bits -= 32;
            const UInt32 word = static_cast<UInt32>(_cache >> _bits);
            const SizeT pos = _buf.size();
            _buf.resize(pos + 4);
            Byte* dst = _buf.data() + pos;
            dst[0] = static_cast<Byte>(word >> 24); dst[1] = static_cast<Byte>(word >> 16);
            dst[2] = static_cast<Byte>(word >> 8); dst[3] = static_cast<Byte>(word);
        }
    }
    void drainBytes() {
        while (_bits >= 8) {
            _bits -= 8; _buf.push_back(static_cast<Byte>(_cache >> _bits));
        }
        _cache &= (UInt64(1) << _bits) - 1;
    }
    unsigned tailBits() const { return _bits; }
    Byte tailByte() const { return static_cast<Byte>(_cache); }
    void appendBlock(const EncodedBlock& blk) {
        _buf.reserve(_buf.size() + blk.bytes.size() + 8);
        if (!_bits) _buf.insert(_buf.end(), blk.bytes.begin(), blk.bytes.end());
        else {
            SizeT i = 0;
            for (; i + 4 <= blk.bytes.size(); i += 4) {
                const Byte* p = blk.bytes.data() + i;
                write(32, (UInt32(p[0]) << 24) | (UInt32(p[1]) << 16) | (UInt32(p[2]) << 8) | p[3]);
            }
            for (; i < blk.bytes.size(); ++i) write(8, blk.bytes[i]);
        }
        write(blk.tailBits, blk.tailByte);
        drainBytes();
    }
    void flush() {
        drainBytes();
        if (_bits) _buf.push_back(static_cast<Byte>(_cache << (8 - _bits)));
        _bits = 0; _cache = 0;
    }
};

// ================================================================
// MTF + zero-run encoding of BWT output -> Huffman symbols
//
// Huffman symbol mapping (matches BZip2Decoder):
//   0 = RUNA, 1 = RUNB   (zero-run encoding)
//   2..numInUse = MTF value (0-based) + 1   (non-zero MTF values shifted by +1)
//   numInUse+1 = EOB
// ================================================================
static void encodeMtf(const Byte* data, UInt32 size, const Byte* seq, unsigned numInUse,
                      std::vector<UInt16>& symbols) {
    Byte mtf[256];
    std::memcpy(mtf, seq, numInUse);
    symbols.resize(size + 1);
    UInt16* dst = symbols.data();
    unsigned zeroRun = 0;
    auto flush = [&] {
        while (zeroRun) {
            --zeroRun;
            *dst++ = static_cast<UInt16>(zeroRun & 1);
            zeroRun >>= 1;
        }
    };
    for (UInt32 i = 0; i < size; ++i) {
        const Byte b = data[i];
        if (b == mtf[0]) { ++zeroRun; continue; }
        unsigned p = 1;
        while (mtf[p] != b) ++p;
        if (p < 8) for (unsigned j = p; j; --j) mtf[j] = mtf[j - 1];
        else std::memmove(mtf + 1, mtf, p);
        mtf[0] = b;
        flush();
        *dst++ = static_cast<UInt16>(p + 1);
    }
    flush();
    *dst++ = static_cast<UInt16>(numInUse + 1);
    symbols.resize(static_cast<SizeT>(dst - symbols.data()));
}

// ================================================================
// Build BWT output string from BlockSort indices
// ================================================================
static void buildBwtOutput(std::vector<Byte>& bwtBuf, const UInt32* indices, UInt32 blockSize, const Byte* data) {
    bwtBuf.resize(blockSize);
    for (UInt32 i = 0; i < blockSize; i++) {
        UInt32 cur = indices[i] & 0xFFFFF; // kIndexMask = (1<<20)-1
        if (cur == 0)
            bwtBuf[i] = data[blockSize - 1];
        else
            bwtBuf[i] = data[cur - 1];
    }
}

// ================================================================
// RLE1: bzip2 pre-BWT run-length encoding (runs of 4+ → 4 bytes + count)
// ================================================================
struct BzEncoderScratch {
    std::vector<UInt32> indices;
    std::vector<Byte> bwtOutput;
    std::vector<UInt16> symbols;
};

static auto encodeSingleBlock(const std::vector<Byte>& rleData, EncodedBlock& encoded,
                               BzEncoderScratch& scratch) -> VoidResult {
    const UInt32 rleSize = static_cast<UInt32>(rleData.size());
    auto& indices = scratch.indices;
    indices.resize(BLOCK_SORT_BUF_SIZE(rleSize));
    const UInt32 bwtPrimaryIndex = BlockSort(indices.data(), rleData.data(), rleSize);
    auto& bwtOutput = scratch.bwtOutput;
    buildBwtOutput(bwtOutput, indices.data(), rleSize, rleData.data());
    const UInt32 computedCrc = encoded.crc;
    // 5. Build in-use bitmap (over BWT output)
    Byte inUse[256] = {};
    for (UInt32 i = 0; i < rleSize; i++)
        inUse[bwtOutput[i]] = 1;

    unsigned numInUse = 0;
    Byte seqToUnseq[256];
    for (unsigned i = 0; i < 256; i++) {
        if (inUse[i]) {
            seqToUnseq[numInUse] = (Byte)i;
            numInUse++;
        }
    }
    if (numInUse == 0)
        return ErrorCode::DataError;

    unsigned alphaSize = numInUse + 2; // RUNA+RUNB + MTF + EOB

    auto& symbols = scratch.symbols;
    encodeMtf(bwtOutput.data(), rleSize, seqToUnseq, numInUse, symbols);
    const unsigned numGroups = static_cast<unsigned>((symbols.size() + kGroupSize - 1) / kGroupSize);
    if (numGroups > kNumSelectorsMax) return ErrorCode::DataError;
    const unsigned numTables = symbols.size() < 200 ? 2 : symbols.size() < 600 ? 3 :
                               symbols.size() < 1200 ? 4 : symbols.size() < 2400 ? 5 : 6;
    UInt32 freq[6][kMaxAlphaSize] = {};
    UInt32 codes[6][kMaxAlphaSize] = {};
    Byte lengths[6][kMaxAlphaSize] = {};
    std::vector<Byte> selectors(numGroups);
    UInt32 total[kMaxAlphaSize] = {};
    for (UInt16 sym : symbols) ++total[sym];
    unsigned start = 0;
    UInt32 remaining = static_cast<UInt32>(symbols.size());
    for (unsigned t = 0; t < numTables; ++t) {
        const UInt32 target = remaining / (numTables - t);
        UInt32 sum = 0;
        unsigned end = start;
        while (end < alphaSize && (sum < target || end == start)) sum += total[end++];
        for (unsigned i = 0; i < alphaSize; ++i) lengths[t][i] = (i >= start && i < end) ? 0 : 15;
        start = end; remaining -= sum;
    }
    for (unsigned iteration = 0; iteration < 4; ++iteration) {
        std::memset(freq, 0, sizeof(freq));
        // Six 10-bit lanes fit in one UInt64. A group costs at most
        // 50 * 16 = 800 bits per table, so lane sums cannot carry.
        UInt64 packedLengths[kMaxAlphaSize] = {};
        for (unsigned i = 0; i < alphaSize; ++i)
            for (unsigned t = 0; t < numTables; ++t)
                packedLengths[i] |= UInt64(lengths[t][i]) << (10 * t);
        for (unsigned g = 0; g < numGroups; ++g) {
            const SizeT begin = g * kGroupSize;
            const SizeT end = std::min(begin + kGroupSize, symbols.size());
            UInt64 sum = 0;
            for (SizeT i = begin; i < end; ++i) sum += packedLengths[symbols[i]];
            unsigned cost[6] = {};
            for (unsigned t = 0; t < numTables; ++t) cost[t] = static_cast<unsigned>((sum >> (10 * t)) & 1023);
            unsigned best = 0;
            for (unsigned t = 1; t < numTables; ++t) if (cost[t] < cost[best]) best = t;
            selectors[g] = static_cast<Byte>(best);
            for (SizeT i = begin; i < end; ++i) ++freq[best][symbols[i]];
        }
        for (unsigned t = 0; t < numTables; ++t) {
            // Every alphabet symbol needs a length in the bzip2 table syntax.
            for (unsigned i = 0; i < alphaSize; ++i) if (!freq[t][i]) freq[t][i] = 1;
            Huffman_Generate(freq[t], codes[t], lengths[t], alphaSize, kHuffEncMaxLen);
        }
    }

    // 8. Encode block to local bit-aligned buffer
    encoded.bytes.clear();
    encoded.bytes.reserve(rleSize + rleSize / 8 + 4096);
    BzBitWriter bw(encoded.bytes);
    bw.write(8, 0x31);
    bw.write(8, 0x41);
    bw.write(8, 0x59);
    bw.write(8, 0x26);
    bw.write(8, 0x53);
    bw.write(8, 0x59);
    bw.write(8, (Byte)(computedCrc >> 24));
    bw.write(8, (Byte)(computedCrc >> 16));
    bw.write(8, (Byte)(computedCrc >> 8));
    bw.write(8, (Byte)(computedCrc));
    bw.write(1, 0);
    bw.write(kNumOrigBits, bwtPrimaryIndex);

    UInt32 inUse16 = 0;
    for (unsigned i = 0; i < 16; i++) {
        bool any = false;
        for (unsigned j = 0; j < 16; j++)
            if (inUse[i * 16 + j]) {
                any = true;
                break;
            }
        if (any)
            inUse16 |= (1u << (15 - i));
    }
    bw.write(16, inUse16);
    for (unsigned i = 0; i < 16; i++) {
        if (inUse16 & (1u << (15 - i))) {
            UInt32 bits = 0;
            for (unsigned j = 0; j < 16; j++)
                if (inUse[i * 16 + j])
                    bits |= (1u << (15 - j));
            bw.write(16, bits);
        }
    }

    bw.write(kNumTablesBits, numTables);
    bw.write(kNumSelectorsBits, numGroups);
    {
        UInt32 mtfState = 0x543210;
        for (unsigned g = 0; g < numGroups; g++) {
            unsigned tableVal = selectors[g];
            unsigned j;
            for (j = 0; j < kNumTablesMax; j++) {
                if (((mtfState >> (4 * j)) & 0xF) == tableVal)
                    break;
            }
            for (unsigned k = 0; k < j; k++)
                bw.write(1, 1);
            bw.write(1, 0);
            UInt32 tmp = (mtfState >> (4 * j)) & 0xF;
            UInt32 mask = (1u << (4 * (j + 1))) - 1;
            mtfState = ((mtfState << 4) & mask) | (mtfState & ~mask) | tmp;
        }
    }

    for (unsigned t = 0; t < numTables; t++) {
        const Byte* lens = lengths[t];
        unsigned curLen = lens[0];
        if (curLen < 1)
            curLen = 1;
        if (curLen > kMaxHuffmanLen)
            curLen = kMaxHuffmanLen;
        bw.write(kNumLevelsBits, curLen);
        for (unsigned i = 0; i < alphaSize; i++) {
            unsigned target = lens[i];
            if (target < 1)
                target = 1;
            if (target > kMaxHuffmanLen)
                target = kMaxHuffmanLen;
            while (curLen != target) {
                bw.write(1, 1);
                if (target > curLen) {
                    bw.write(1, 0);
                    curLen++;
                } else {
                    bw.write(1, 1);
                    curLen--;
                }
            }
            bw.write(1, 0);
        }
    }

    for (unsigned g = 0; g < numGroups; ++g) {
        const unsigned t = selectors[g];
        const SizeT end = std::min<SizeT>((g + 1) * kGroupSize, symbols.size());
        for (SizeT i = g * kGroupSize; i < end; ++i) bw.write(lengths[t][symbols[i]], codes[t][symbols[i]]);
    }
    bw.drainBytes();
    encoded.tailBits = bw.tailBits();
    encoded.tailByte = bw.tailByte();
    return {};
}

// ================================================================
// Main BZip2 Encoder
// ================================================================
class BZip2Encoder : public ICoder {
    UInt32 _blockSize;
    Byte _level;
    UInt32 _numThreads = 1;

  public:
    BZip2Encoder() : _blockSize(kBlockSizeMax), _level(9) {}

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _numThreads = numThreads > 0 ? numThreads : 1;
        return {};
    }

    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; i++) {
            if (props[i].id == CoderPropID::Level) {
                if (auto* v = std::get_if<UInt32>(&props[i].value)) {
                    unsigned lev = (unsigned)std::min(*v, UInt32(9));
                    // Match 7-Zip: level 5 and above use full 900 KB blocks.
                    _level = static_cast<Byte>(lev >= 5 ? 9 : lev >= 1 ? lev * 2 - 1 : 1);
                    _blockSize = _level * kBlockSizeStep;
                }
            } else if (props[i].id == CoderPropID::DictionarySize) {
                if (auto* v = std::get_if<UInt32>(&props[i].value)) {
                    _level = static_cast<Byte>((std::max(UInt32(kBlockSizeStep), std::min(*v, kBlockSizeMax)) + kBlockSizeStep - 1) / kBlockSizeStep);
                    _blockSize = _level * kBlockSizeStep;
                }
            } else if (props[i].id == CoderPropID::NumThreads) {
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _numThreads = *v > 0 ? *v : 1;
            }
        }
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        Byte hdr[4] = {'B', 'Z', 'h', (Byte)('0' + _level)};
        Z7_TRY(outStream.writeExact(hdr, sizeof(hdr)));

        std::vector<Byte> outBuf;
        BzBitWriter bw(outBuf);
        UInt64 inputBytes = 0, outputBytes = sizeof(hdr), received = 0;
        UInt32 combinedCrc = 0;
        auto report = [&]() { return !progress || progress->onProgress(&inputBytes, &outputBytes); };
        const unsigned workers = std::min(_numThreads, 16u);
        struct Slot {
            std::vector<Byte> rle;
            EncodedBlock encoded;
            VoidResult result;
            std::future<void> ready;
        };
        std::vector<Slot> slots(workers * 2);
        BzEncoderScratch singleScratch;
        // Declared last so workers finish before slot storage is destroyed on errors.
        BzWorkers pool(workers > 1 ? workers : 0);
        Byte readBuffer[256 * 1024];
        SizeT pos = 0, available = 0;
        bool eof = false;
        SizeT submitted = 0, emitted = 0;
        auto emit = [&]() -> VoidResult {
            auto& slot = slots[emitted % slots.size()];
            if (slot.ready.valid()) slot.ready.get();
            Z7_TRY(slot.result);
            bw.appendBlock(slot.encoded);
            combinedCrc = ((combinedCrc << 1) | (combinedCrc >> 31)) ^ slot.encoded.crc;
            if (!outBuf.empty()) {
                Z7_TRY(outStream.writeExact(outBuf.data(), outBuf.size()));
                outputBytes += outBuf.size(); outBuf.clear();
            }
            inputBytes += slot.encoded.inputSize;
            ++emitted;
            return report() ? VoidResult{} : VoidResult{ErrorCode::ProgressAbort};
        };
        while (!eof) {
            if (submitted - emitted == slots.size()) Z7_TRY(emit());
            auto& slot = slots[submitted % slots.size()];
            slot.rle.resize(_blockSize);
            Byte* const rle = slot.rle.data();
            SizeT rleSize = 0;
            slot.encoded.inputSize = 0;
            BZip2Crc crc;
            Byte runByte = 0;
            unsigned run = 0;
            SizeT crcBegin = pos;
            auto flushRun = [&] {
                if (!run) return;
                const unsigned literals = std::min(run, 4u);
                for (unsigned i = 0; i < literals; ++i) rle[rleSize++] = runByte;
                if (run >= 4) rle[rleSize++] = static_cast<Byte>(run - 4);
                run = 0;
            };
            // Reserve five bytes for the pending run; it never straddles a block.
            while (rleSize < _blockSize - 5) {
                if (pos == available) {
                    crc.update(readBuffer + crcBegin, pos - crcBegin);
                    crcBegin = pos;
                    SizeT request = sizeof(readBuffer);
                    if (inSize) request = static_cast<SizeT>(std::min<UInt64>(request, *inSize - received));
                    if (!report()) return ErrorCode::ProgressAbort;
                    if (!request) { eof = true; break; }
                    auto read = inStream.read(readBuffer, request);
                    if (!read) return read.error();
                    available = read.value(); pos = 0; crcBegin = 0; received += available;
                    if (!available) {
                        if (inSize && received < *inSize) return ErrorCode::UnexpectedEnd;
                        eof = true; break;
                    }
                }
                const Byte b = readBuffer[pos];
                if (run && (b != runByte || run == 259)) {
                    flushRun();
                    if (rleSize >= _blockSize - 5) break;
                }
                runByte = b; ++run; ++pos;
                ++slot.encoded.inputSize;
            }
            crc.update(readBuffer + crcBegin, pos - crcBegin);
            flushRun();
            slot.rle.resize(rleSize);
            if (slot.rle.empty()) break;
            slot.encoded.crc = crc.digest();
            if (workers > 1) slot.ready = pool.submit([&slot] {
                thread_local BzEncoderScratch scratch;
                slot.result = encodeSingleBlock(slot.rle, slot.encoded, scratch);
            });
            else slot.result = encodeSingleBlock(slot.rle, slot.encoded, singleScratch);
            ++submitted;
            while (emitted < submitted) {
                auto& head = slots[emitted % slots.size()];
                if (head.ready.valid() && head.ready.wait_for(std::chrono::seconds(0)) != std::future_status::ready) break;
                Z7_TRY(emit());
            }
        }
        while (emitted < submitted) Z7_TRY(emit());

        // The combined CRC covers every block, not only the final block.
        bw.write(8, 0x17);
        bw.write(8, 0x72);
        bw.write(8, 0x45);
        bw.write(8, 0x38);
        bw.write(8, 0x50);
        bw.write(8, 0x90);
        bw.write(8, (Byte)(combinedCrc >> 24));
        bw.write(8, (Byte)(combinedCrc >> 16));
        bw.write(8, (Byte)(combinedCrc >> 8));
        bw.write(8, (Byte)(combinedCrc));
        bw.flush();

        Z7_TRY(outStream.writeExact(outBuf.data(), outBuf.size()));
        outputBytes += outBuf.size();
        return report() ? VoidResult{} : VoidResult{ErrorCode::ProgressAbort};
    }
};

} // anonymous namespace

static struct BZip2EncoderReg {
    BZip2EncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40202, "BZip2", 1, 1, false, true, false}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<BZip2Encoder>(); });
    }
} g_bzip2EncoderReg;

} // namespace lib7z::codec
