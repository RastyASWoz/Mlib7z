// BZip2Decoder.cpp — BZip2 decoder
// Replaces: CPP/7zip/Compress/BZip2Decoder.cpp (~1777 lines)
// Core algorithm: bit reader → block header → Huffman tables → MTF + RLE → inverse BWT

#include "lib7z/codec/Coder.h"
#include "BZip2Internal.h"
#include "lib7z/core/CodecRegistry.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

namespace lib7z::codec {
namespace {

// ================================================================
// BZip2 constants
// ================================================================
static constexpr Byte  kFinSig[6]   = {0x17, 0x72, 0x45, 0x38, 0x50, 0x90};
static constexpr Byte  kBlockSig[6] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x59};
static constexpr unsigned kNumOrigBits    = 24;
static constexpr unsigned kNumTablesBits  = 3;
static constexpr unsigned kNumTablesMin   = 2;
static constexpr unsigned kNumTablesMax   = 6;
static constexpr unsigned kNumLevelsBits  = 5;
static constexpr unsigned kMaxHuffmanLen  = 20;
static constexpr unsigned kMaxAlphaSize   = 258;
static constexpr unsigned kGroupSize      = 50;
static constexpr unsigned kBlockSizeStep  = 100000;
static constexpr unsigned kBlockSizeMultMax = 9;
static constexpr UInt32   kBlockSizeMax   = kBlockSizeMultMax * kBlockSizeStep;
static constexpr unsigned kNumSelectorsBits = 15;
static constexpr unsigned kNumSelectorsMax  = 18002;

// ================================================================
// Huffman decoder for BZip2 (max 20-bit symbols, up to 258 alpha)
// ================================================================
static constexpr unsigned kHuffBitsBz = 20;
static constexpr unsigned kNumTableBits = 11;

struct BzHuffEntry {
    UInt16 sym;
    Byte   len;
};

class BzHuffDecoder {
    BzHuffEntry _short[1u << kNumTableBits];
    UInt32      _limit[kHuffBitsBz + 1];
    UInt32      _base[kHuffBitsBz + 1];
    unsigned    _offset[kHuffBitsBz + 1];
    UInt16      _syms[kMaxAlphaSize];

public:
    void reset() {
        std::memset(_short, 0, sizeof(_short));
        std::memset(_limit, 0, sizeof(_limit));
        std::memset(_base, 0, sizeof(_base));
        std::memset(_offset, 0, sizeof(_offset));
        std::memset(_syms, 0, sizeof(_syms));
    }

    bool build(const Byte* lens, unsigned numSym) {
        reset();
        if (numSym > kMaxAlphaSize) return false;
        unsigned cnt[kHuffBitsBz + 1] = {};
        for (unsigned i = 0; i < numSym; i++) {
            if (lens[i] > kHuffBitsBz) return false;
            if (lens[i]) cnt[lens[i]]++;
        }

        UInt32 code = 0;
        unsigned offset = 0;
        unsigned pos[kHuffBitsBz + 1] = {};
        UInt32 nextCode[kHuffBitsBz + 1] = {};
        for (unsigned b = 1; b <= kHuffBitsBz; b++) {
            _base[b] = code;
            _offset[b] = offset;
            pos[b] = offset;
            nextCode[b] = code;
            code += cnt[b];
            if (code > (1u << b)) return false;
            _limit[b] = code << (kHuffBitsBz - b);
            offset += cnt[b];
            code <<= 1;
        }

        for (unsigned sym = 0; sym < numSym; sym++) {
            unsigned len = lens[sym];
            if (len == 0) continue;
            _syms[pos[len]++] = (UInt16)sym;
            UInt32 c = nextCode[len]++;
            if (len <= kNumTableBits) {
                UInt32 base = c << (kNumTableBits - len);
                UInt32 numFill = 1u << (kNumTableBits - len);
                for (UInt32 fill = 0; fill < numFill; fill++) {
                    _short[base + fill].sym = (UInt16)sym;
                    _short[base + fill].len = (Byte)len;
                }
            }
        }
        return true;
    }

    UInt32 decode(UInt32 val, unsigned& symLen) const {
        const auto& e = _short[val >> (kHuffBitsBz - kNumTableBits)];
        if (e.len > 0) {
            symLen = e.len;
            return e.sym;
        }
        unsigned b = kNumTableBits + 1;
        while (b <= kHuffBitsBz && val >= _limit[b])
            ++b;
        if (b > kHuffBitsBz)
            return 0xFFFFFFFFu;
        symLen = b;
        return _syms[_offset[b] + ((val >> (kHuffBitsBz - b)) - _base[b])];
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
        if (_eof || _error != ErrorCode::Ok) return false;
        SizeT request = sizeof(_input);
        if (_limit) request = (SizeT)std::min<UInt64>(request, *_limit - _received);
        if (!request) return false;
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
        if (_eof && _limit) _error = ErrorCode::UnexpectedEnd;
        return !_eof;
    }

    void fillBits(unsigned n) {
        if (_bits >= n) return;
        if (_lim - _p >= 4 && _bits <= 32) {
            UInt32 v = (static_cast<UInt32>(_p[0]) << 24) | (static_cast<UInt32>(_p[1]) << 16) |
                       (static_cast<UInt32>(_p[2]) << 8) | static_cast<UInt32>(_p[3]);
            _p += 4;
            _buf = (_buf << 32) | v;
            _bits += 32;
            if (_bits >= n) return;
        }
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

    void initMemory(const Byte* data, SizeT size, UInt64 bitOffset, const UInt64& written) {
        _stream = nullptr; _limit.reset(); _progress = nullptr; _written = &written;
        _p = data + static_cast<SizeT>(bitOffset / 8); _lim = data + size;
        _received = size; _buf = 0; _bits = 0;
        _failed = false; _eof = true; _error = ErrorCode::Ok;
        read(static_cast<unsigned>(bitOffset % 8));
    }
    UInt64 bitPos() const { return (_received - static_cast<UInt64>(_lim - _p)) * 8 - _bits; }

    bool reportProgress() const {
        if (!_progress) return true;
        UInt64 consumed = _received - (_lim - _p) - _bits / 8;
        return _progress->onProgress(&consumed, _written);
    }

    UInt32 read(unsigned n) {
        fillBits(n);
        if (_bits < n) { _failed = true; return 0; }
        UInt32 v = (UInt32)(_buf >> (_bits - n));
        _bits -= n;
        _buf &= (UInt64(1) << _bits) - 1;
        return v;
    }

    UInt32 peek(unsigned n) {
        fillBits(n);
        if (_bits < n) return (UInt32)(_buf << (n - _bits));
        return (UInt32)(_buf >> (_bits - n));
    }

    bool failed() const { return _failed || _error != ErrorCode::Ok; }
    auto error(ErrorCode fallback = ErrorCode::Ok) const -> ErrorCode {
        return _error == ErrorCode::Ok ? fallback : _error;
    }
    void alignToByte() { consumeBits(_bits % 8); }
    bool hasData() { return _bits >= 8 || _p != _lim || refill(); }
    void consumeBits(unsigned n) {
        if (_bits < n) { _failed = true; return; }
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
    Byte   _level;
    bool   _streamEof;
    UInt32 _combinedCrc = 0;
    bool   _hasFooterCrc = false;
    UInt32 _footerCombinedCrc = 0;
    bool _nsis = false;
    UInt32 _numThreads = 1;

    struct ParsedBlock {
        std::vector<Byte> data;
        UInt32 origPtr = 0;
        UInt32 blockSize = 0;
        UInt32 storedCrc = 0;
    };

    Byte   _lens[kMaxAlphaSize];
    Byte   _inUse[256];
    unsigned _numInUse;
    unsigned _numTables;
    unsigned _numSelectors;
    Byte   _selectors[kNumSelectorsMax];

    std::vector<UInt32> _tt;

public:
    BZip2Decoder() : _blockSizeMax(0), _level(0), _streamEof(false)
        , _numInUse(0), _numTables(0), _numSelectors(0) {}

    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto setNumThreads(UInt32 numThreads) -> VoidResult override {
        _numThreads = numThreads > 0 ? numThreads : 1;
        return {};
    }

    auto setProperties(const CoderProperty* properties, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; ++i) {
            if (properties[i].id == CoderPropID::NsisMode) {
                auto value = std::get_if<bool>(&properties[i].value);
                if (!value) return ErrorCode::InvalidArg;
                _nsis = *value;
            } else if (properties[i].id == CoderPropID::NumThreads) {
                if (auto value = std::get_if<UInt32>(&properties[i].value))
                    _numThreads = *value > 0 ? *value : 1;
            }
        }
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream,
              std::optional<UInt64> inSize, std::optional<UInt64>,
              IProgress* progress) -> VoidResult override
    {
        _written = 0;
        if (!_nsis && _numThreads > 1 && (!inSize || *inSize >= (512u << 10)))
            return codeParallel(inStream, outStream, inSize, progress);
        _br.init(inStream, inSize, progress, _written);
        do {
            _streamEof = false;
            _combinedCrc = 0;
            _hasFooterCrc = false;
            _footerCombinedCrc = 0;
            if (!readStreamHeader()) return _br.error(ErrorCode::DataError);
            ParsedBlock blk;
            std::vector<Byte> output;
            while (!_streamEof) {
                auto parsed = parseBlock(blk);
                if (!parsed) return _br.error(_br.failed() ? ErrorCode::UnexpectedEnd : parsed.error());
                if (_streamEof) break;
                Z7_TRY(inverseBwtToBuffer(blk, _nsis, output, _tt));
                for (SizeT pos = 0; pos < output.size(); pos += 65536) {
                    const SizeT size = std::min<SizeT>(65536, output.size() - pos);
                    Z7_TRY(outStream.writeExact(output.data() + pos, size));
                    _written += size;
                    if (!_br.reportProgress()) return ErrorCode::ProgressAbort;
                }
                _combinedCrc = ((_combinedCrc << 1) | (_combinedCrc >> 31)) ^ blk.storedCrc;
            }
            if (_br.failed()) return _br.error(ErrorCode::UnexpectedEnd);
            if (!_nsis && (!_hasFooterCrc || _footerCombinedCrc != _combinedCrc))
                return ErrorCode::DataError;
            _br.alignToByte();
        } while (_br.hasData());
        if (_br.error() != ErrorCode::Ok) return _br.error();
        return {};
    }

private:
    auto codeParallel(io::SequentialReader& input, io::SequentialWriter& output,
                      std::optional<UInt64> limit, IProgress* progress) -> VoidResult {
        constexpr SizeT windowCapacity = 24u << 20;
        const SizeT capacity = limit ? static_cast<SizeT>(std::min<UInt64>(*limit, windowCapacity)) : windowCapacity;
        std::vector<Byte> window(capacity + 8);
        SizeT length = 0;
        UInt64 received = 0, base = 0, current = 0;
        bool eof = false, needHeader = true;
        UInt32 combined = 0, blockLimit = 0;
        const unsigned workers = std::min(_numThreads, 16u);
        struct DecodedBlock {
            UInt64 start = 0, end = 0;
            UInt32 crc = 0, size = 0;
            VoidResult result = ErrorCode::DataError;
            std::vector<Byte> bytes;
        };
        std::vector<DecodedBlock> blocks(workers);
        std::vector<std::future<void>> pending;
        BzWorkers pool(workers);
        auto report = [&] {
            const UInt64 consumed = base + current / 8;
            return !progress || progress->onProgress(&consumed, &_written);
        };
        auto fill = [&]() -> VoidResult {
            const SizeT discard = static_cast<SizeT>(current / 8);
            if (discard) {
                std::memmove(window.data(), window.data() + discard, length - discard);
                base += discard; length -= discard; current %= 8;
            }
            while (length < capacity && !eof) {
                if (!report()) return ErrorCode::ProgressAbort;
                SizeT request = capacity - length;
                if (limit) request = static_cast<SizeT>(std::min<UInt64>(request, *limit - received));
                if (!request) { eof = true; break; }
                auto read = input.read(window.data() + length, request);
                if (!read) return read.error();
                if (!read.value()) {
                    if (limit && received < *limit) return ErrorCode::UnexpectedEnd;
                    eof = true; break;
                }
                length += read.value(); received += read.value();
            }
            std::memset(window.data() + length, 0, 8);
            return {};
        };
        auto signature = [&](UInt64 bit) -> UInt64 {
            const Byte* p = window.data() + static_cast<SizeT>(bit / 8);
            UInt64 word = 0;
            for (unsigned i = 0; i < 7; ++i) word = (word << 8) | p[i];
            return (word >> (8 - static_cast<unsigned>(bit % 8))) & 0xFFFFFFFFFFFFull;
        };
        Z7_TRY(fill());
        for (;;) {
            if (needHeader) {
                if (current + 32 > length * 8) {
                    if (!eof) { Z7_TRY(fill()); continue; }
                    return ErrorCode::UnexpectedEnd;
                }
                const Byte* p = window.data() + static_cast<SizeT>(current / 8);
                if (p[0] != 'B' || p[1] != 'Z' || p[2] != 'h' || p[3] < '1' || p[3] > '9')
                    return ErrorCode::DataError;
                blockLimit = (p[3] - '0') * kBlockSizeStep;
                current += 32; combined = 0; needHeader = false;
            }
            // All eight bit phases are tested, with a 16-bit prefilter per byte.
            pending.clear();
            SizeT count = 0;
            for (SizeT byte = static_cast<SizeT>(current / 8); byte + 6 <= length && count < blocks.size(); ++byte) {
                const UInt32 prefix = (UInt32(window[byte]) << 16) | (UInt32(window[byte + 1]) << 8) | window[byte + 2];
                for (unsigned phase = 0; phase < 8 && count < blocks.size(); ++phase) {
                    const UInt64 bit = UInt64(byte) * 8 + phase;
                    if (bit < current || bit + 48 > length * 8) continue;
                    if (((prefix >> (8 - phase)) & 0xFFFF) != 0x3141 || signature(bit) != 0x314159265359ull) continue;
                    auto& result = blocks[count++];
                    result.start = bit;
                    pending.push_back(pool.submit([&, bit, target = &result] {
                        // Worker-local parser and transform storage persist across windows.
                        thread_local BZip2Decoder decoder;
                        thread_local ParsedBlock parsed;
                        decoder._nsis = false; decoder._streamEof = false;
                        decoder._blockSizeMax = kBlockSizeMax;
                        decoder._br.initMemory(window.data(), length, bit, decoder._written);
                        target->result = decoder.parseBlock(parsed);
                        if (decoder._br.failed()) target->result = ErrorCode::UnexpectedEnd;
                        target->end = decoder._br.bitPos();
                        target->crc = parsed.storedCrc; target->size = parsed.blockSize;
                        if (target->result && !decoder._streamEof)
                            target->result = inverseBwtToBuffer(parsed, false, target->bytes, decoder._tt);
                        else target->result = ErrorCode::DataError;
                    }));
                }
            }
            // Join every job before returning an error or mutating the shared window.
            for (auto& job : pending) job.get();
            bool advanced = false;
            for (SizeT i = 0; i < count; ++i) {
                auto& result = blocks[i];
                if (result.start != current) continue;
                if (!result.result || result.size > blockLimit) break;
                Z7_TRY(output.writeExact(result.bytes.data(), result.bytes.size()));
                _written += result.bytes.size();
                combined = ((combined << 1) | (combined >> 31)) ^ result.crc;
                current = result.end; advanced = true;
                if (!report()) return ErrorCode::ProgressAbort;
            }
            if (current + 80 <= length * 8 && signature(current) == 0x177245385090ull) {
                BzBitReader footer;
                footer.initMemory(window.data(), length, current + 48, _written);
                if (footer.read(32) != combined) return ErrorCode::DataError;
                current = (footer.bitPos() + 7) & ~UInt64(7);
                if (current == length * 8 && !eof) { Z7_TRY(fill()); }
                if (current == length * 8 && eof) return {};
                needHeader = true;
                continue;
            }
            if (advanced) continue;
            // A block crossing the window edge is retried from its exact bit
            // position after compaction. A legal block fits in this window.
            if (!eof && current >= 8) { Z7_TRY(fill()); continue; }
            for (SizeT i = 0; i < count; ++i)
                if (blocks[i].start == current && !blocks[i].result) return blocks[i].result.error();
            return eof && current + 80 > length * 8 ? ErrorCode::UnexpectedEnd : ErrorCode::DataError;
        }
    }

    bool readStreamHeader() {
        if (_nsis) { _blockSizeMax = kBlockSizeMax; return true; }
        if (_br.read(8) != 'B') return false;
        if (_br.read(8) != 'Z') return false;
        if (_br.read(8) != 'h') return false;
        UInt32 lev = _br.read(8);
        if (lev < '1' || lev > '9') return false;
        _level = (Byte)(lev - '0');
        _blockSizeMax = _level * kBlockSizeStep;
        return true;
    }

    bool readBlockHeader(UInt32& crc, bool& randomised, UInt32& origPtr) {
        if (_nsis) {
            Byte first = _br.readByte();
            if (first == 0x17) { _streamEof = !_br.failed(); return false; }
            if (first != 0x31) return false;
            crc = 0; randomised = false; origPtr = _br.read(24); return !_br.failed();
        }
        Byte sig[6];
        for (auto& s : sig) s = _br.readByte();
        if (sig[0] == kBlockSig[0] && sig[1] == kBlockSig[1] &&
            sig[2] == kBlockSig[2] && sig[3] == kBlockSig[3] &&
            sig[4] == kBlockSig[4] && sig[5] == kBlockSig[5]) {
            crc = _br.read(32);
            randomised = _br.read(1) != 0;
            origPtr = _br.read(kNumOrigBits);
            return true;
        }
        if (sig[0] == kFinSig[0] && sig[1] == kFinSig[1] &&
            sig[2] == kFinSig[2] && sig[3] == kFinSig[3] &&
            sig[4] == kFinSig[4] && sig[5] == kFinSig[5]) {
            _footerCombinedCrc = _br.read(32);
            _hasFooterCrc = !_br.failed();
            _streamEof = _hasFooterCrc;
            return false;
        }
        return false;
    }

    auto parseBlock(ParsedBlock& out) -> VoidResult {
        UInt32 storedCrc = 0;
        bool randomised = false;
        UInt32 origPtr = 0;

        if (!readBlockHeader(storedCrc, randomised, origPtr)) {
            if (_streamEof) return {};
            return ErrorCode::DataError;
        }
        if (randomised || origPtr >= _blockSizeMax) return ErrorCode::DataError;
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
        if (_numInUse == 0) return ErrorCode::DataError;

        // Read Huffman tables and selectors
        _numTables = _br.read(kNumTablesBits);
        if (_numTables < kNumTablesMin || _numTables > kNumTablesMax) return ErrorCode::DataError;

        _numSelectors = _br.read(kNumSelectorsBits);
        if (_numSelectors == 0 || _numSelectors > kNumSelectorsMax) return ErrorCode::DataError;

        // Read selectors (MTF-encoded)
        {
            UInt32 mtf = 0x543210;
            for (unsigned i = 0; i < _numSelectors; i++) {
                unsigned j;
                for (j = 0; _br.read(1); j++) {
                    if (j + 1 >= _numTables) return ErrorCode::DataError;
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
                    if (curLen < 1 || curLen > kMaxHuffmanLen) return ErrorCode::DataError;
                    if (_br.read(1) == 0) break;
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
        Byte mtfBuf[256];
        for (unsigned i = 0; i < _numInUse; i++) mtfBuf[i] = (Byte)seqToUnseq[i];

        auto& blockData = out.data;
        blockData.resize(_blockSizeMax);
        Byte* dst = blockData.data();
        const BzHuffDecoder* curHuff = &huffs[_selectors[0]];

        while (true) {
            if (groupSize == 0) {
                groupPos++;
                if (groupPos >= _numSelectors) return ErrorCode::DataError;
                groupSize = kGroupSize;
                curHuff = &huffs[_selectors[groupPos]];
            }
            groupSize--;

            UInt32 sym;
            unsigned codeLen = 0;
            {
                UInt32 val = _br.peek(kHuffBitsBz);
                sym = curHuff->decode(val, codeLen);
                if (sym == 0xFFFFFFFFu) return ErrorCode::DataError;
                _br.consumeBits(codeLen);
                if (_br.failed()) return ErrorCode::UnexpectedEnd;
            }
            if (sym < 2) {
                if (runPower >= 20) return ErrorCode::DataError;
                runCounter += (sym + 1u) << runPower;
                runPower++;
                if (_blockSizeMax - blockSize < runCounter) return ErrorCode::DataError;
                continue;
            }

            if (runCounter > 0) {
                std::memset(dst + blockSize, mtfBuf[0], runCounter);
                blockSize += runCounter;
                runCounter = 0;
                runPower = 0;
            }

            sym -= 1;
            if (sym < _numInUse) {
                if (blockSize >= _blockSizeMax) return ErrorCode::DataError;

                const unsigned mtfIndex = sym;
                const Byte b = mtfBuf[mtfIndex];
                if (mtfIndex > 0) {
                    std::memmove(mtfBuf + 1, mtfBuf, mtfIndex);
                    mtfBuf[0] = b;
                }

                dst[blockSize++] = b;
                continue;
            }

            if (sym == _numInUse)
                break;
            return ErrorCode::DataError;
        }

        // Flush final run
        if (runCounter > 0) {
            std::memset(dst + blockSize, mtfBuf[0], runCounter);
            blockSize += runCounter;
        }
        blockData.resize(blockSize);

        if (_br.failed()) return ErrorCode::UnexpectedEnd;
        out.origPtr = origPtr;
        out.blockSize = blockSize;
        out.storedCrc = storedCrc;
        return {};
    }

    static auto inverseBwtToBuffer(const ParsedBlock& blk, bool nsis, std::vector<Byte>& outBytes,
                                   std::vector<UInt32>& tt) -> VoidResult {
        const UInt32 blockSize = blk.blockSize;
        if (!blockSize || blk.origPtr >= blockSize) return ErrorCode::DataError;
        const Byte* data = blk.data.data();

        UInt32 count[256] = {};
        for (UInt32 i = 0; i < blockSize; i++)
            count[data[i]]++;

        UInt32 pos[256];
        UInt32 sum = 0;
        for (unsigned i = 0; i < 256; i++) {
            pos[i] = sum;
            sum += count[i];
        }

        tt.resize(blockSize);
        for (UInt32 i = 0; i < blockSize; i++) {
            unsigned b = data[i];
            UInt32 p = pos[b]++;
            tt[p] = (i << 8) | b;
        }

        // First reconstruct the RLE1 bytes, then expand into a reusable buffer.
        // This keeps the pointer-chasing loop free of CRC and output growth.
        outBytes.resize(blockSize);
        UInt32 tPos = tt[blk.origPtr];
        for (UInt32 i = 0; i < blockSize; ++i) {
            outBytes[i] = static_cast<Byte>(tPos);
            tPos = tt[tPos >> 8];
        }
        SizeT expanded = 0;
        unsigned reps = 0;
        Byte prev = 0;
        for (UInt32 i = 0; i < blockSize; ++i) {
            const Byte b = outBytes[i];
            if (reps == 4) { expanded += b; reps = 0; }
            else { ++expanded; reps = b == prev ? reps + 1 : 1; prev = b; }
        }
        if (reps == 4) return ErrorCode::DataError;
        // tt is no longer needed for traversal and provides reusable RLE storage.
        Byte* rle = reinterpret_cast<Byte*>(tt.data());
        std::memcpy(rle, outBytes.data(), blockSize);
        outBytes.resize(expanded);
        Byte* dst = outBytes.data();
        reps = 0; prev = 0;
        for (UInt32 i = 0; i < blockSize; ++i) {
            const Byte b = rle[i];
            if (reps == 4) { std::memset(dst, prev, b); dst += b; reps = 0; }
            else { *dst++ = b; reps = b == prev ? reps + 1 : 1; prev = b; }
        }
        BZip2Crc crc;
        crc.update(outBytes.data(), outBytes.size());
        if (!nsis && crc.digest() != blk.storedCrc) return ErrorCode::DataError;
        return {};
    }


};

} // anonymous namespace

static struct BZip2DecoderReg {
    BZip2DecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40202, "BZip2", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<BZip2Decoder>(); },
            nullptr);
    }
} g_bzip2DecoderReg;

} // namespace lib7z::codec
