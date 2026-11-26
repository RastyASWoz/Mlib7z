// BZip2Encoder.cpp -- BZip2 encoder (full implementation)
// Replaces: CPP/7zip/Compress/BZip2Encoder.cpp
// Pipeline: BWT -> MTF + zero-run encoding -> Huffman -> bitstream

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "BwtSort.h"
#include "HuffEnc.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static constexpr unsigned kBlockSizeMultMax = 9;
static constexpr UInt32 kBlockSizeStep = 100000;
static constexpr UInt32 kBlockSizeMax = kBlockSizeMultMax * kBlockSizeStep;
static constexpr unsigned kNumOrigBits = 24;
static constexpr unsigned kNumTableBits = 10;
static constexpr unsigned kNumTablesBits = 3;
static constexpr unsigned kNumTablesMin = 2;
static constexpr unsigned kNumTablesMax = 6;
static constexpr unsigned kNumLevelsBits = 5;
static constexpr unsigned kMaxHuffmanLen = 20;
static constexpr unsigned kMaxAlphaSize = 258;
static constexpr unsigned kGroupSize = 50;
static constexpr unsigned kNumSelectorsBits = 15;
static constexpr unsigned kHuffEncMaxLen = 16; // Z7_HUFFMAN_LEN_MAX from HuffEnc.h
static constexpr unsigned kNumTableIndexBits = 10;
static constexpr unsigned kNumSelectorsMax = 18002; // 2 + kBlockSizeMax / kGroupSize
static constexpr unsigned kRleModeRepSize = 4;

// ================================================================
// BZip2 CRC (same polynomial as decoder)
// ================================================================
class BZip2Crc {
    UInt32 _v;

  public:
    void init() { _v = 0xFFFFFFFF; }
    void update(Byte b) { _v = (_v << 8) ^ CrcTable[(_v >> 24) ^ b]; }
    UInt32 digest() const { return _v ^ 0xFFFFFFFF; }

  private:
    static const UInt32 CrcTable[256];
};

const UInt32 BZip2Crc::CrcTable[256] = {
    0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4326D9, 0x130476DC, 0x17C56B6B, 0x1A864DB2, 0x1E475005, 0x2608EDB8,
    0x22C9F00F, 0x2F8AD6D6, 0x2B4BCB61, 0x350C9B64, 0x31CD86D3, 0x3C8EA00A, 0x384FBDBD, 0x4C11DB70, 0x48D0C6C7,
    0x4593E01E, 0x4152FDA9, 0x5F15ADAC, 0x5BD4B01B, 0x569796C2, 0x52568B75, 0x6A1936C8, 0x6ED82B7F, 0x639B0DA6,
    0x675A1011, 0x791D4014, 0x7DDC5DA3, 0x709F7B7A, 0x745E66CD, 0x9823B6E0, 0x9CE2AB57, 0x91A18D8E, 0x95609039,
    0x8B27C03C, 0x8FE6DD8B, 0x82A5FB52, 0x8664E6E5, 0xBE2B5B58, 0xBAEA46EF, 0xB7A96036, 0xB3687D81, 0xAD2F2D84,
    0xA9EE3033, 0xA4AD16EA, 0xA06C0B5D, 0xD4326D90, 0xD0F37027, 0xDDB056FE, 0xD9714B49, 0xC7361B4C, 0xC3F706FB,
    0xCEB42022, 0xCA753D95, 0xF23A8028, 0xF6FB9D9F, 0xFBB8BB46, 0xFF79A6F1, 0xE13EF6F4, 0xE5FFEB43, 0xE8BCCD9A,
    0xEC7DD02D, 0x34867077, 0x30476DC0, 0x3D044B19, 0x39C556AE, 0x278206AB, 0x23431B1C, 0x2E003DC5, 0x2AC12072,
    0x128E9DCF, 0x164F8078, 0x1B0CA6A1, 0x1FCDBB16, 0x018AEB13, 0x054BF6A4, 0x0808D07D, 0x0CC9CDCA, 0x7897AB07,
    0x7C56B6B0, 0x71159069, 0x75D48DDE, 0x6B93DDDB, 0x6F52C06C, 0x6211E6B5, 0x66D0FB02, 0x5E9F46BF, 0x5A5E5B08,
    0x571D7DD1, 0x53DC6066, 0x4D9B3063, 0x495A2DD4, 0x44190B0D, 0x40D816BA, 0xACA5C697, 0xA864DB20, 0xA527FDF9,
    0xA1E6E04E, 0xBFA1B04B, 0xBB60ADFC, 0xB6238B25, 0xB2E29692, 0x8AAD2B2F, 0x8E6C3698, 0x832F1041, 0x87EE0DF6,
    0x99A95DF3, 0x9D684044, 0x902B669D, 0x94EA7B2A, 0xE0B41DE7, 0xE4750050, 0xE9362689, 0xEDF73B3E, 0xF3B06B3B,
    0xF771768C, 0xFA325055, 0xFEF34DE2, 0xC6BCF05F, 0xC27DEDE8, 0xCF3ECB31, 0xCBFFD686, 0xD5B88683, 0xD1799B34,
    0xDC3ABDED, 0xD8FBA05A, 0x690CE0EE, 0x6DCDFD59, 0x608EDB80, 0x644FC637, 0x7A089632, 0x7EC98B85, 0x738AAD5C,
    0x774BB0EB, 0x4F040D56, 0x4BC510E1, 0x46863638, 0x42472B8F, 0x5C007B8A, 0x58C1663D, 0x558240E4, 0x51435D53,
    0x251D3B9E, 0x21DC2629, 0x2C9F00F0, 0x285E1D47, 0x36194D42, 0x32D850F5, 0x3F9B762C, 0x3B5A6B9B, 0x0315D626,
    0x07D4CB91, 0x0A97ED48, 0x0E56F0FF, 0x1011A0FA, 0x14D0BD4D, 0x19939B94, 0x1D528623, 0xF12F560E, 0xF5EE4BB9,
    0xF8AD6D60, 0xFC6C70D7, 0xE22B20D2, 0xE6EA3D65, 0xEBA91BBC, 0xEF68060B, 0xD727BBB6, 0xD3E6A601, 0xDEA580D8,
    0xDA649D6F, 0xC423CD6A, 0xC0E2D0DD, 0xCDA1F604, 0xC960EBB3, 0xBD3E8D7E, 0xB9FF90C9, 0xB4BCB610, 0xB07DABA7,
    0xAE3AFBA2, 0xAAFBE615, 0xA7B8C0CC, 0xA379DD7B, 0x9B3660C6, 0x9FF77D71, 0x92B45BA8, 0x9675461F, 0x8832161A,
    0x8CF30BAD, 0x81B02D74, 0x857130C3, 0x5D8A9099, 0x594B8D2E, 0x5408ABF7, 0x50C9B640, 0x4E8EE645, 0x4A4FFBF2,
    0x470CDD2B, 0x43CDC09C, 0x7B827D21, 0x7F436096, 0x7200464F, 0x76C15BF8, 0x68860BFD, 0x6C47164A, 0x61043093,
    0x65C52D24, 0x119B4BE9, 0x155A565E, 0x18197087, 0x1CD86D30, 0x029F3D35, 0x065E2082, 0x0B1D065B, 0x0FDC1BEC,
    0x3793A651, 0x3352BBE6, 0x3E119D3F, 0x3AD08088, 0x2497D08D, 0x2056CD3A, 0x2D15EBE3, 0x29D4F654, 0xC5A92679,
    0xC1683BCE, 0xCC2B1D17, 0xC8EA00A0, 0xD6AD50A5, 0xD26C4D12, 0xDF2F6BCB, 0xDBEE767C, 0xE3A1CBC1, 0xE760D676,
    0xEA23F0AF, 0xEEE2ED18, 0xF0A5BD1D, 0xF464A0AA, 0xF9278673, 0xFDE69BC4, 0x89B8FD09, 0x8D79E0BE, 0x803AC667,
    0x84FBDBD0, 0x9ABC8BD5, 0x9E7D9662, 0x933EB0BB, 0x97FFAD0C, 0xAFB010B1, 0xAB710D06, 0xA6322BDF, 0xA2F33668,
    0xBCB4666D, 0xB8757BDA, 0xB5365D03, 0xB1F740B4};

// ================================================================
// Bit writer (MSB-first, symmetrical to the decoder's BzBitReader)
// ================================================================
class BzBitWriter {
    std::vector<Byte>& _buf;
    UInt32 _cache;
    unsigned _bits;

  public:
    BzBitWriter(std::vector<Byte>& buf) : _buf(buf), _cache(0), _bits(0) {}

    void write(unsigned n, UInt32 v) {
        if (n == 0)
            return;
        _cache = (_cache << n) | (v & ((1u << n) - 1));
        _bits += n;
        while (_bits >= 8) {
            _buf.push_back((Byte)(_cache >> (_bits - 8)));
            _bits -= 8;
        }
        _cache &= (1u << _bits) - 1;
    }

    void writeByte(Byte b) { write(8, b); }

    void flush() {
        if (_bits > 0) {
            _buf.push_back((Byte)(_cache << (8 - _bits)));
            _bits = 0;
            _cache = 0;
        }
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
static std::vector<UInt32> encodeMtf(const Byte* bwtData, UInt32 blockSize, const Byte* seqToUnseq, unsigned numInUse) {
    // MTF list (actual byte values in sorted order)
    Byte mtf[256];
    for (unsigned i = 0; i < numInUse; i++)
        mtf[i] = seqToUnseq[i];

    std::vector<UInt32> symbols;
    symbols.reserve(blockSize + 16);

    unsigned zeroRun = 0;

    for (UInt32 i = 0; i < blockSize; i++) {
        Byte b = bwtData[i];

        // Find MTF position (linear scan - fine for typical alphabets)
        unsigned p = 0;
        while (mtf[p] != b)
            p++;

        // Move to front
        if (p > 0) {
            Byte tmp = mtf[p];
            ::memmove(mtf + 1, mtf, p);
            mtf[0] = tmp;
        }

        if (p == 0) {
            zeroRun++;
        } else {
            // Flush zero-run using RUNA/RUNB encoding
            while (zeroRun > 0) {
                if (zeroRun & 1) {
                    symbols.push_back(0); // RUNA
                    zeroRun = (zeroRun - 1) >> 1;
                } else {
                    symbols.push_back(1); // RUNB
                    zeroRun = (zeroRun - 2) >> 1;
                }
            }
            // Emit MTF value shifted by +1 (RUNA/RUNB occupy 0,1)
            symbols.push_back(p + 1);
        }
    }

    // Flush any trailing zero-run
    while (zeroRun > 0) {
        if (zeroRun & 1) {
            symbols.push_back(0);
            zeroRun = (zeroRun - 1) >> 1;
        } else {
            symbols.push_back(1);
            zeroRun = (zeroRun - 2) >> 1;
        }
    }

    return symbols;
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
static std::vector<Byte> rle1Encode(const Byte* src, UInt32 size) {
    if (size == 0)
        return {};
    std::vector<Byte> dst;
    dst.reserve(size + size / 10);
    UInt32 i = 0;
    while (i < size) {
        Byte b = src[i];
        UInt32 j = i + 1;
        while (j < size && src[j] == b && (j - i) < (kRleModeRepSize + 255))
            j++;
        UInt32 runLen = j - i;
        if (runLen < kRleModeRepSize) {
            for (UInt32 k = 0; k < runLen; k++)
                dst.push_back(b);
        } else {
            for (UInt32 k = 0; k < kRleModeRepSize; k++)
                dst.push_back(b);
            dst.push_back((Byte)(runLen - kRleModeRepSize));
        }
        i = j;
    }
    return dst;
}

// ================================================================
// Write Huffman-encoded data in groups of 50, alternating tables
// ================================================================
static void writeEncodedData(BzBitWriter& bw, const std::vector<UInt32>& symbols, unsigned numGroups,
                             const UInt32* codes0, const Byte* lens0, const UInt32* codes1, const Byte* lens1) {
    for (unsigned g = 0; g < numGroups; g++) {
        unsigned start = g * kGroupSize;
        unsigned end = start + kGroupSize;
        if (end > (unsigned)symbols.size())
            end = (unsigned)symbols.size();

        unsigned tableIdx = g & 1;
        const UInt32* codes = (tableIdx == 0) ? codes0 : codes1;
        const Byte* lens = (tableIdx == 0) ? lens0 : lens1;

        for (unsigned i = start; i < end; i++) {
            UInt32 sym = symbols[i];
            bw.write(lens[sym], codes[sym]);
        }
    }
}

// ================================================================
// Main BZip2 Encoder
// ================================================================
class BZip2Encoder : public ICoder {
    UInt32 _blockSize;
    Byte _level;

  public:
    BZip2Encoder() : _blockSize(kBlockSizeMax), _level(9) {}

    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; i++) {
            if (props[i].id == CoderPropID::Level) {
                if (auto* v = std::get_if<UInt32>(&props[i].value)) {
                    unsigned lev = (unsigned)std::min(*v, UInt32(9));
                    _level = (Byte)(lev < 1 ? 1 : lev);
                    _blockSize = _level * kBlockSizeStep;
                }
            } else if (props[i].id == CoderPropID::DictionarySize) {
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _blockSize = std::max(UInt32(kBlockSizeStep), std::min(*v, kBlockSizeMax));
            }
        }
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        Byte hdr[4] = {'B', 'Z', 'h', (Byte)('0' + _level)};
        Z7_TRY(outStream.writeExact(hdr, sizeof(hdr)));

        // RLE1 can expand a run of four bytes to five.
        std::vector<Byte> data(_blockSize * 4 / 5);
        std::vector<Byte> blockBuf;
        BzBitWriter bw(blockBuf);
        UInt64 inputBytes = 0, outputBytes = sizeof(hdr);
        UInt32 combinedCrc = 0;
        auto report = [&]() { return !progress || progress->onProgress(&inputBytes, &outputBytes); };
        bool eof = false;
        while (!eof) {
            UInt32 inputSize = 0;
            while (inputSize < data.size()) {
                auto result = inStream.read(data.data() + inputSize, data.size() - inputSize);
                if (!result)
                    return result.error();
                if (*result == 0) {
                    eof = true;
                    break;
                }
                inputSize += static_cast<UInt32>(*result);
            }
            if (!inputSize)
                break;
            if (!report())
                return ErrorCode::ProgressAbort;
            // ============================================================
            // 1. RLE1 (pre-BWT run-length encoding)
            // ============================================================
            std::vector<Byte> rleData = rle1Encode(data.data(), inputSize);
            UInt32 rleSize = (UInt32)rleData.size();

            // ============================================================
            // 2. BWT on RLE1-encoded data
            // ============================================================
            size_t sortBufSize = BLOCK_SORT_BUF_SIZE(rleSize);
            std::vector<UInt32> indices(sortBufSize);
            UInt32 bwtPrimaryIndex = BlockSort(indices.data(), rleData.data(), rleSize);
            if (!report())
                return ErrorCode::ProgressAbort;

            // 3. Build BWT output from indices
            std::vector<Byte> bwtOutput;
            buildBwtOutput(bwtOutput, indices.data(), rleSize, rleData.data());

            // 4. Compute CRC over original input (NOT RLE/BWT data)
            BZip2Crc crc;
            crc.init();
            for (UInt32 i = 0; i < inputSize; i++)
                crc.update(data[i]);
            UInt32 computedCrc = crc.digest();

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

            // 6. MTF + zero-run encoding -> Huffman symbols
            auto symbols = encodeMtf(bwtOutput.data(), rleSize, seqToUnseq, numInUse);
            symbols.push_back(alphaSize - 1); // EOB symbol

            // 6. Count symbol frequencies, split by group (table 0 = even, table 1 = odd)
            unsigned numGroups = (unsigned)((symbols.size() + kGroupSize - 1) / kGroupSize);
            if (numGroups > kNumSelectorsMax)
                return ErrorCode::DataError;

            std::vector<UInt32> freq0(alphaSize, 0);
            std::vector<UInt32> freq1(alphaSize, 0);

            for (unsigned g = 0; g < numGroups; g++) {
                unsigned start = g * kGroupSize;
                unsigned end = start + kGroupSize;
                if (end > (unsigned)symbols.size())
                    end = (unsigned)symbols.size();
                std::vector<UInt32>& f = (g & 1) ? freq1 : freq0;
                for (unsigned i = start; i < end; i++)
                    f[symbols[i]]++;
            }

            // Ensure every symbol has at least frequency 1 so that
            // Huffman_Generate assigns valid code lengths for the delta encoding
            for (unsigned i = 0; i < alphaSize; i++) {
                if (freq0[i] == 0)
                    freq0[i] = 1;
                if (freq1[i] == 0)
                    freq1[i] = 1;
            }

            // 7. Build Huffman tables
            std::vector<UInt32> codes0(alphaSize, 0);
            std::vector<Byte> lens0(alphaSize, 0);
            std::vector<UInt32> codes1(alphaSize, 0);
            std::vector<Byte> lens1(alphaSize, 0);
            std::vector<UInt32> p0(alphaSize, 0);
            std::vector<UInt32> p1(alphaSize, 0);

            Huffman_Generate(freq0.data(), p0.data(), lens0.data(), alphaSize, kHuffEncMaxLen);
            Huffman_Generate(freq1.data(), p1.data(), lens1.data(), alphaSize, kHuffEncMaxLen);

            for (unsigned i = 0; i < alphaSize; i++) {
                codes0[i] = p0[i];
                codes1[i] = p1[i];
            }

            // ============================================================
            // 8. Write block to bitstream
            // ============================================================
            // Block signature: 0x314159265359
            bw.write(8, 0x31);
            bw.write(8, 0x41);
            bw.write(8, 0x59);
            bw.write(8, 0x26);
            bw.write(8, 0x53);
            bw.write(8, 0x59);

            // Block CRC (32 bits, MSB first)
            bw.write(8, (Byte)(computedCrc >> 24));
            bw.write(8, (Byte)(computedCrc >> 16));
            bw.write(8, (Byte)(computedCrc >> 8));
            bw.write(8, (Byte)(computedCrc));

            // Randomised flag: 0 (not randomized)
            bw.write(1, 0);

            // Original pointer (24 bits)
            bw.write(kNumOrigBits, bwtPrimaryIndex);

            // In-use bitmap (16-bit group mask + per-group 16-bit details)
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

            // Number of Huffman tables: 2 (3 bits)
            bw.write(kNumTablesBits, 2);

            // Number of selectors (15 bits)
            bw.write(kNumSelectorsBits, numGroups);

            // Write selectors (MTF-encoded table indices)
            // Initial MTF state: 6 nibbles [5,4,3,2,1,0] = 0x543210
            {
                UInt32 mtfState = 0x543210;
                for (unsigned g = 0; g < numGroups; g++) {
                    unsigned tableVal = g & 1;
                    // Find position of tableVal in MTF nibbles
                    unsigned j;
                    for (j = 0; j < kNumTablesMax; j++) {
                        if (((mtfState >> (4 * j)) & 0xF) == tableVal)
                            break;
                    }
                    // Write j '1' bits then a '0' bit (unary encoding of j)
                    for (unsigned k = 0; k < j; k++)
                        bw.write(1, 1);
                    bw.write(1, 0);
                    // Move nibble j to front
                    UInt32 tmp = (mtfState >> (4 * j)) & 0xF;
                    UInt32 mask = (1u << (4 * (j + 1))) - 1;
                    mtfState = ((mtfState << 4) & mask) | (mtfState & ~mask) | tmp;
                }
            }

            // Write Huffman code lengths for each table (delta encoded)
            for (unsigned t = 0; t < 2; t++) {
                const Byte* lens = (t == 0) ? lens0.data() : lens1.data();

                // Initial length (5 bits) - must be in [1, kMaxHuffmanLen]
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

                    // Walk from curLen to target, ±1 per change
                    while (curLen != target) {
                        bw.write(1, 1); // change
                        if (target > curLen) {
                            bw.write(1, 0); // increase (0)
                            curLen++;
                        } else {
                            bw.write(1, 1); // decrease (1)
                            curLen--;
                        }
                    }
                    bw.write(1, 0); // no change -> assigns curLen to this symbol
                }
            }

            // Write encoded data (groups of 50, alternating between table 0 and 1)
            writeEncodedData(bw, symbols, numGroups, codes0.data(), lens0.data(), codes1.data(), lens1.data());

            combinedCrc = ((combinedCrc << 1) | (combinedCrc >> 31)) ^ computedCrc;
            Z7_TRY(outStream.writeExact(blockBuf.data(), blockBuf.size()));
            inputBytes += inputSize;
            outputBytes += blockBuf.size();
            blockBuf.clear();
            if (!report())
                return ErrorCode::ProgressAbort;
        }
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

        Z7_TRY(outStream.writeExact(blockBuf.data(), blockBuf.size()));
        outputBytes += blockBuf.size();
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
