// BZip2Decoder.cpp — BZip2 decoder
// Replaces: CPP/7zip/Compress/BZip2Decoder.cpp (~1777 lines)
// Core algorithm: bit reader → block header → Huffman tables → MTF + RLE → inverse BWT

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

// ================================================================
// BZip2 constants
// ================================================================
static constexpr Byte kFinSig[6] = {0x17, 0x72, 0x45, 0x38, 0x50, 0x90};
static constexpr Byte kBlockSig[6] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x59};
static constexpr unsigned kNumOrigBits = 24;
static constexpr unsigned kNumTablesBits = 3;
static constexpr unsigned kNumTablesMin = 2;
static constexpr unsigned kNumTablesMax = 6;
static constexpr unsigned kNumLevelsBits = 5;
static constexpr unsigned kMaxHuffmanLen = 20;
static constexpr unsigned kMaxAlphaSize = 258;
static constexpr unsigned kGroupSize = 50;
static constexpr unsigned kBlockSizeStep = 100000;
static constexpr unsigned kBlockSizeMultMax = 9;
static constexpr UInt32 kBlockSizeMax = kBlockSizeMultMax * kBlockSizeStep;
static constexpr unsigned kNumSelectorsBits = 15;
static constexpr unsigned kNumSelectorsMax = 18002;
static constexpr unsigned kMaxSymsPerBlock = kBlockSizeMax + kBlockSizeMax / 10;
static constexpr unsigned kRleModeRepSize = 4;

// ================================================================
// BZip2 CRC (bzip2 CRC-32: polynomial 0x04C11DB7, init 0xFFFFFFFF, final XOR)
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
// Huffman decoder for BZip2 (max 20-bit symbols, up to 258 alpha)
// ================================================================
static constexpr unsigned kHuffBitsBz = 20;
static constexpr unsigned kNumTableBits = 10;

struct BzHuffEntry {
    UInt16 sym;
    Byte len;
    UInt32 code;
};

class BzHuffDecoder {
    BzHuffEntry _short[1u << kNumTableBits];
    BzHuffEntry _long[512];
    unsigned _longCount;

  public:
    void reset() {
        std::memset(_short, 0, sizeof(_short));
        std::memset(_long, 0, sizeof(_long));
        _longCount = 0;
    }

    bool build(const Byte* lens, unsigned numSym) {
        reset();
        unsigned cnt[kHuffBitsBz + 1] = {};
        for (unsigned i = 0; i < numSym; i++)
            if (lens[i] && lens[i] <= kHuffBitsBz)
                cnt[lens[i]]++;

        UInt32 code = 0;
        UInt32 nextCode[kHuffBitsBz + 1] = {};
        for (unsigned b = 1; b <= kHuffBitsBz; b++) {
            code = (code + cnt[b - 1]) << 1;
            nextCode[b] = code;
        }

        for (unsigned sym = 0; sym < numSym; sym++) {
            unsigned len = lens[sym];
            if (len == 0)
                continue;
            if (len > kHuffBitsBz)
                return false;
            UInt32 c = nextCode[len]++;
            if (len <= kNumTableBits) {
                // MSB-first canonical: short table indexed by top 10 bits
                UInt32 base = c << (kNumTableBits - len);
                UInt32 numFill = 1u << (kNumTableBits - len);
                for (UInt32 fill = 0; fill < numFill; fill++) {
                    _short[base + fill].sym = (UInt16)sym;
                    _short[base + fill].len = (Byte)len;
                }
            } else {
                UInt32 rev = 0;
                UInt32 tmp = c;
                for (unsigned i = 0; i < len; i++) {
                    rev = (rev << 1) | (tmp & 1);
                    tmp >>= 1;
                }
                if (_longCount >= 512)
                    return false;
                _long[_longCount].sym = (UInt16)sym;
                _long[_longCount].len = (Byte)len;
                _long[_longCount].code = rev;
                _longCount++;
            }
        }
        return true;
    }

    UInt32 decode(UInt32 val, unsigned& symLen) const {
        auto& e = _short[val >> (kHuffBitsBz - kNumTableBits)];
        if (e.len > 0 && e.len <= kNumTableBits) {
            symLen = e.len;
            return e.sym;
        }
        for (unsigned i = 0; i < _longCount; i++) {
            unsigned len = _long[i].len;
            if (len == 0)
                continue;
            UInt32 top = val >> (kHuffBitsBz - len);
            UInt32 revBits = 0;
            for (unsigned j = 0; j < len; j++) {
                revBits = (revBits << 1) | (top & 1);
                top >>= 1;
            }
            if (revBits == _long[i].code) {
                symLen = len;
                return _long[i].sym;
            }
        }
        return 0xFFFFFFFFu;
    }
};

// ================================================================
// MSB-first bit reader for BZip2
// ================================================================
class BzBitReader {
    Byte _input[65536];
    const Byte* _p;
    const Byte* _lim;
    io::SequentialReader* _stream;
    std::optional<UInt64> _limit;
    IProgress* _progress;
    const UInt64* _written;
    UInt64 _received;
    UInt64 _buf;
    unsigned _bits;
    bool _failed, _eof;
    ErrorCode _error;

    bool refill() {
        if (_eof || _error != ErrorCode::Ok)
            return false;
        SizeT request = sizeof(_input);
        if (_limit)
            request = (SizeT)std::min<UInt64>(request, *_limit - _received);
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
        _lim = _input + result.value();
        _received += result.value();
        _eof = _p == _lim;
        if (_eof && _limit)
            _error = ErrorCode::UnexpectedEnd;
        return !_eof;
    }

    void fillBits(unsigned n) {
        while (_bits < n && (_p != _lim || refill())) {
            _buf = (_buf << 8) | *_p++;
            _bits += 8;
        }
    }

  public:
    void init(io::SequentialReader& stream, std::optional<UInt64> limit, IProgress* progress, const UInt64& written) {
        _stream = &stream;
        _limit = limit;
        _progress = progress;
        _written = &written;
        _p = _lim = _input;
        _received = _buf = 0;
        _bits = 0;
        _failed = _eof = false;
        _error = ErrorCode::Ok;
    }

    bool reportProgress() const {
        if (!_progress)
            return true;
        UInt64 consumed = _received - (_lim - _p) - _bits / 8;
        return _progress->onProgress(&consumed, _written);
    }

    UInt32 read(unsigned n) {
        fillBits(n);
        if (_bits < n) {
            _failed = true;
            return 0;
        }
        UInt32 v = (UInt32)(_buf >> (_bits - n));
        _bits -= n;
        _buf &= (UInt64(1) << _bits) - 1;
        return v;
    }

    UInt32 peek(unsigned n) {
        fillBits(n);
        if (_bits < n)
            return (UInt32)(_buf << (n - _bits));
        return (UInt32)(_buf >> (_bits - n));
    }

    bool failed() const { return _failed || _error != ErrorCode::Ok; }
    auto error(ErrorCode fallback = ErrorCode::Ok) const -> ErrorCode {
        return _error == ErrorCode::Ok ? fallback : _error;
    }
    void alignToByte() { consumeBits(_bits % 8); }
    bool hasData() { return _bits >= 8 || _p != _lim || refill(); }
    void consumeBits(unsigned n) {
        if (_bits < n) {
            _failed = true;
            return;
        }
        _bits -= n;
        _buf &= (UInt64(1) << _bits) - 1;
    }

    Byte readByte() { return (Byte)read(8); }
};

// ================================================================
// Main BZip2 Decoder
// ================================================================
class BZip2Decoder : public ICoder {
    BzBitReader _br;
    UInt64 _written = 0;

    UInt32 _blockSizeMax;
    Byte _level;
    bool _streamEof;
    UInt32 _combinedCrc = 0;
    bool _nsis = false;

    Byte _lens[kMaxAlphaSize];
    Byte _inUse[256];
    unsigned _numInUse;
    unsigned _numTables;
    unsigned _numSelectors;
    Byte _selectors[kNumSelectorsMax];

    std::vector<UInt32> _tt;

  public:
    BZip2Decoder() : _blockSizeMax(0), _level(0), _streamEof(false), _numInUse(0), _numTables(0), _numSelectors(0) {}

    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto setProperties(const CoderProperty* properties, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; ++i)
            if (properties[i].id == CoderPropID::NsisMode) {
                auto value = std::get_if<bool>(&properties[i].value);
                if (!value)
                    return ErrorCode::InvalidArg;
                _nsis = *value;
            }
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        _written = 0;
        _br.init(inStream, inSize, progress, _written);
        do {
            _streamEof = false;
            _combinedCrc = 0;
            if (!readStreamHeader())
                return _br.error(ErrorCode::DataError);
            while (!_streamEof) {
                auto result = decodeBlock(outStream);
                if (!result)
                    return _br.error(result.error());
            }
            if (_br.failed())
                return _br.error(ErrorCode::UnexpectedEnd);
            _br.alignToByte();
        } while (_br.hasData());
        if (_br.error() != ErrorCode::Ok)
            return _br.error();
        return {};
    }

  private:
    bool readStreamHeader() {
        if (_nsis) {
            _blockSizeMax = kBlockSizeMax;
            return true;
        }
        if (_br.read(8) != 'B')
            return false;
        if (_br.read(8) != 'Z')
            return false;
        if (_br.read(8) != 'h')
            return false;
        UInt32 lev = _br.read(8);
        if (lev < '1' || lev > '9')
            return false;
        _level = (Byte)(lev - '0');
        _blockSizeMax = _level * kBlockSizeStep;
        return true;
    }

    bool readBlockHeader(UInt32& crc, bool& randomised, UInt32& origPtr) {
        if (_nsis) {
            Byte first = _br.readByte();
            if (first == 0x17) {
                _streamEof = !_br.failed();
                return false;
            }
            if (first != 0x31)
                return false;
            crc = 0;
            randomised = false;
            origPtr = _br.read(24);
            return !_br.failed();
        }
        Byte sig[6];
        for (auto& s : sig)
            s = _br.readByte();
        if (sig[0] == kBlockSig[0] && sig[1] == kBlockSig[1] && sig[2] == kBlockSig[2] && sig[3] == kBlockSig[3] &&
            sig[4] == kBlockSig[4] && sig[5] == kBlockSig[5]) {
            crc = _br.read(32);
            randomised = _br.read(1) != 0;
            origPtr = _br.read(kNumOrigBits);
            return true;
        }
        if (sig[0] == kFinSig[0] && sig[1] == kFinSig[1] && sig[2] == kFinSig[2] && sig[3] == kFinSig[3] &&
            sig[4] == kFinSig[4] && sig[5] == kFinSig[5]) {
            UInt32 expected = _br.read(32);
            _streamEof = !_br.failed() && expected == _combinedCrc;
            return false;
        }
        return false;
    }

    auto decodeBlock(io::SequentialWriter& outStream) -> VoidResult {
        UInt32 storedCrc = 0;
        bool randomised = false;
        UInt32 origPtr = 0;

        if (!readBlockHeader(storedCrc, randomised, origPtr)) {
            if (_streamEof)
                return {};
            return ErrorCode::DataError;
        }
        if (randomised || origPtr >= _blockSizeMax)
            return ErrorCode::DataError;
        // Read bitmap of used symbols
        UInt32 inUse16 = _br.read(16);
        std::memset(_inUse, 0, sizeof(_inUse));
        _numInUse = 0;
        for (unsigned i = 0; i < 16; i++) {
            if (inUse16 & (1u << (15 - i))) {
                UInt32 bits = _br.read(16);
                for (unsigned j = 0; j < 16; j++) {
                    if (bits & (1u << (15 - j)))
                        _inUse[i * 16 + j] = 1;
                }
            }
        }

        unsigned seqToUnseq[256];
        _numInUse = 0;
        for (unsigned i = 0; i < 256; i++) {
            if (_inUse[i]) {
                seqToUnseq[_numInUse] = i;
                _numInUse++;
            }
        }
        if (_numInUse == 0)
            return ErrorCode::DataError;

        // Read Huffman tables and selectors
        _numTables = _br.read(kNumTablesBits);
        if (_numTables < kNumTablesMin || _numTables > kNumTablesMax)
            return ErrorCode::DataError;

        _numSelectors = _br.read(kNumSelectorsBits);
        if (_numSelectors == 0 || _numSelectors > kNumSelectorsMax)
            return ErrorCode::DataError;

        // Read selectors (MTF-encoded)
        {
            UInt32 mtf = 0x543210;
            for (unsigned i = 0; i < _numSelectors; i++) {
                unsigned j;
                for (j = 0; _br.read(1); j++) {
                    if (j >= _numTables)
                        return ErrorCode::DataError;
                }
                UInt32 tmp = (mtf >> (4 * j)) & 0xF;
                UInt32 mask = (1u << (4 * (j + 1))) - 1;
                mtf = ((mtf << 4) & mask) | (mtf & ~mask) | tmp;
                _selectors[i] = (Byte)tmp;
            }
        }

        // Read Huffman code lengths
        BzHuffDecoder huffs[6];
        unsigned alphaSize = _numInUse + 2;
        for (unsigned t = 0; t < _numTables; t++) {
            unsigned curLen = _br.read(kNumLevelsBits);
            std::memset(_lens, 0, sizeof(_lens));
            for (unsigned i = 0; i < alphaSize; i++) {
                for (;;) {
                    if (curLen < 1 || curLen > kMaxHuffmanLen)
                        return ErrorCode::DataError;
                    if (_br.read(1) == 0)
                        break;
                    curLen += 1 - 2 * _br.read(1);
                }
                _lens[i] = (Byte)curLen;
            }
            if (!huffs[t].build(_lens, alphaSize))
                return ErrorCode::DataError;
        }
        // Decode symbols (MTF + RLE)
        unsigned groupPos = 0;
        unsigned groupSize = kGroupSize;
        unsigned runPower = 0;
        UInt32 runCounter = 0;
        UInt32 blockSize = 0;
        unsigned mtfBuf[256];
        for (unsigned i = 0; i < _numInUse; i++)
            mtfBuf[i] = i;

        std::vector<Byte> blockData;
        blockData.reserve(_blockSizeMax + kBlockSizeMax / 10);

        while (true) {
            if (groupSize == 0) {
                groupPos++;
                if (groupPos >= _numSelectors)
                    break;
                groupSize = kGroupSize;
            }
            groupSize--;

            unsigned huffIdx = _selectors[groupPos];

            UInt32 sym;
            unsigned codeLen = 0;
            {
                UInt32 val = _br.peek(kHuffBitsBz);
                sym = huffs[huffIdx].decode(val, codeLen);
                if (sym == 0xFFFFFFFFu)
                    return ErrorCode::DataError;
                _br.consumeBits(codeLen);
                if (_br.failed())
                    return ErrorCode::UnexpectedEnd;
            }
            if (sym < 2) {
                runCounter += (sym + 1u) << runPower;
                runPower++;
                if (_blockSizeMax - blockSize < runCounter)
                    return ErrorCode::DataError;
                continue;
            }

            if (runCounter > 0) {
                unsigned b = seqToUnseq[mtfBuf[0]];
                for (UInt32 i = 0; i < runCounter; i++)
                    blockData.push_back((Byte)b);
                blockSize += runCounter;
                runCounter = 0;
                runPower = 0;
            }

            sym -= 1;
            if (sym < _numInUse) {
                if (blockSize >= _blockSizeMax)
                    return ErrorCode::DataError;

                unsigned mtfIndex = sym;
                unsigned b = seqToUnseq[mtfBuf[mtfIndex]];

                if (mtfIndex > 0) {
                    unsigned tmp = mtfBuf[mtfIndex];
                    for (unsigned i = mtfIndex; i > 0; i--)
                        mtfBuf[i] = mtfBuf[i - 1];
                    mtfBuf[0] = tmp;
                }

                blockData.push_back((Byte)b);
                blockSize++;
                continue;
            }

            if (sym == _numInUse)
                break;
            return ErrorCode::DataError;
        }

        // Flush final run
        if (runCounter > 0) {
            unsigned b = seqToUnseq[mtfBuf[0]];
            for (UInt32 i = 0; i < runCounter; i++)
                blockData.push_back((Byte)b);
            blockSize += runCounter;
        }

        return inverseBWT(blockData, origPtr, blockSize, outStream, storedCrc);
    }

    auto inverseBWT(const std::vector<Byte>& data, UInt32 origPtr, UInt32 blockSize, io::SequentialWriter& outStream,
                    UInt32 storedCrc) -> VoidResult {
        if (!blockSize || origPtr >= blockSize)
            return ErrorCode::DataError;

        // Build cumulative frequency table for inverse BWT
        UInt32 count[256] = {};
        for (UInt32 i = 0; i < blockSize; i++)
            count[data[i]]++;

        UInt32 pos[256];
        UInt32 sum = 0;
        for (unsigned i = 0; i < 256; i++) {
            pos[i] = sum;
            sum += count[i];
        }

        // Build the T transformation: entry = (next_index << 8) | byte_at_position
        _tt.resize(blockSize);
        for (UInt32 i = 0; i < blockSize; i++) {
            unsigned b = data[i];
            UInt32 p = pos[b]++;
            _tt[p] = (i << 8) | b;
        }

        // Traverse the BWT chain with RLE1 expansion
        // (bzip2 encodes runs of 4+ identical bytes as 4 bytes + count byte)
        Byte outBuf[65536];
        SizeT outPos = 0;
        UInt32 tPos = _tt[origPtr] >> 8;
        auto flushOutput = [&]() -> VoidResult {
            Z7_TRY(outStream.writeExact(outBuf, outPos));
            _written += outPos;
            outPos = 0;
            if (!_br.reportProgress())
                return ErrorCode::ProgressAbort;
            return {};
        };

        BZip2Crc crc;
        crc.init();
        int reps = 0;
        unsigned prevByte = 0;
        bool firstByte = true;

        for (UInt32 i = 0; i < blockSize; i++) {
            unsigned b = data[tPos];
            tPos = _tt[tPos] >> 8;

            if (reps != -(int)kRleModeRepSize) {
                // Normal byte output
                if (!firstByte && b != prevByte)
                    reps = 0;
                reps--;
                prevByte = b;
                firstByte = false;
                outBuf[outPos++] = (Byte)b;
                crc.update((Byte)b);
            } else {
                // RLE1: b is repeat count (0-255), output prevByte b more times
                for (unsigned j = 0; j < b; j++) {
                    outBuf[outPos++] = (Byte)prevByte;
                    crc.update((Byte)prevByte);
                    if (outPos == sizeof(outBuf))
                        Z7_TRY(flushOutput());
                }
                reps = 0;
            }

            if (outPos == sizeof(outBuf))
                Z7_TRY(flushOutput());
        }

        if (outPos)
            Z7_TRY(flushOutput());

        if (_br.failed() || (!_nsis && crc.digest() != storedCrc))
            return ErrorCode::DataError;
        _combinedCrc = ((_combinedCrc << 1) | (_combinedCrc >> 31)) ^ storedCrc;

        return {};
    }
};

} // anonymous namespace

static struct BZip2DecoderReg {
    BZip2DecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40202, "BZip2", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<BZip2Decoder>(); }, nullptr);
    }
} g_bzip2DecoderReg;

} // namespace lib7z::codec
