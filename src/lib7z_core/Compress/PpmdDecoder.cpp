// PpmdDecoder.cpp — PPMd decoder wrapping C/Ppmd7.h
// Replaces: CPP/7zip/Compress/PpmdDecoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "Ppmd7.h"

namespace {

using namespace lib7z;

// IByteIn adapter — reads from a Byte buffer one byte at a time
struct ByteInBuf {
    IByteIn vt;
    const Byte* data;
    size_t size;
    size_t pos;
};

static Byte ByteInBuf_Read(IByteInPtr p) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, ByteInBuf, vt);
    if (self->pos >= self->size)
        return 0;
    return self->data[self->pos++];
}

static void InitByteInBuf(ByteInBuf* b, const Byte* data, size_t size) {
    b->vt.Read = ByteInBuf_Read;
    b->data = data;
    b->size = size;
    b->pos = 0;
}

} // anonymous namespace

namespace lib7z::codec {

class PpmdDecoder : public ICoder {
    CPpmd7 _ppmd;
    bool _initialized;
    bool _finishStream;
    Byte _order;
    UInt32 _memSize;
    std::vector<Byte> _outBuf;

  public:
    PpmdDecoder() : _initialized(false), _finishStream(false), _order(PPMD7_MIN_ORDER), _memSize(0) {
        Ppmd7_Construct(&_ppmd);
        _outBuf.resize(1 << 16);
    }

    ~PpmdDecoder() override { Ppmd7_Free(&_ppmd, &g_BigAlloc); }

    auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult override {
        if (size < 5)
            return ErrorCode::InvalidArg;
        _order = data[0];
        UInt32 m = (UInt32)data[1] | ((UInt32)data[2] << 8) | ((UInt32)data[3] << 16) | ((UInt32)data[4] << 24);
        if (_order < PPMD7_MIN_ORDER || _order > PPMD7_MAX_ORDER || m < PPMD7_MIN_MEM_SIZE || m > PPMD7_MAX_MEM_SIZE)
            return ErrorCode::InvalidArg;
        _memSize = m;
        if (!Ppmd7_Alloc(&_ppmd, _memSize, &g_BigAlloc))
            return ErrorCode::OutOfMemory;
        _initialized = true;
        return {};
    }

    auto setFinishMode(UInt32 finishMode) -> VoidResult override {
        _finishStream = (finishMode != 0);
        return {};
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64> outSize, IProgress* progress) -> VoidResult override {
        if (!_initialized)
            return ErrorCode::InvalidArg;

        // Read all input
        std::vector<Byte> inputData;
        Byte buf[65536];
        for (;;) {
            auto r = inStream.read(buf, sizeof(buf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            inputData.insert(inputData.end(), buf, buf + n);
        }

        // Set up IByteIn adapter
        ByteInBuf byteIn;
        InitByteInBuf(&byteIn, inputData.data(), inputData.size());
        _ppmd.rc.dec.Stream = &byteIn.vt;

        if (!Ppmd7z_RangeDec_Init(&_ppmd.rc.dec))
            return ErrorCode::DataError;

        Ppmd7_Init(&_ppmd, _order);

        // Decode symbols
        UInt64 processed = 0;
        UInt64 totalOut = outSize.has_value() ? outSize.value() : UInt64(-1);

        while (processed < totalOut) {
            SizeT toDecode = _outBuf.size();
            UInt64 rem = totalOut - processed;
            if (rem < toDecode)
                toDecode = (SizeT)rem;

            Byte* dst = _outBuf.data();
            Byte* lim = dst + toDecode;
            for (; dst < lim; dst++) {
                int sym = Ppmd7z_DecodeSymbol(&_ppmd);
                if (sym == PPMD7_SYM_ERROR)
                    return ErrorCode::DataError;
                if (sym == PPMD7_SYM_END) {
                    // End-of-stream marker
                    if (_finishStream && _ppmd.rc.dec.Code != 0)
                        return ErrorCode::DataError;
                    totalOut = processed; // stop after current flush
                    break;
                }
                *dst = (Byte)sym;
            }
            SizeT written = (SizeT)(dst - _outBuf.data());
            if (written > 0) {
                Z7_TRY(outStream.writeExact(_outBuf.data(), written));
                processed += written;
            }
            if (written != toDecode)
                break; // end marker hit

            if (progress) {
                UInt64 out = processed;
                if (!progress->onProgress(nullptr, &out))
                    return ErrorCode::ProgressAbort;
            }
        }
        return {};
    }
};

// Registration
static struct PpmdDecoderReg {
    PpmdDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30401, "PPMd", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<PpmdDecoder>(); }, nullptr);
    }
} g_ppmdDecoderReg;

} // namespace lib7z::codec
