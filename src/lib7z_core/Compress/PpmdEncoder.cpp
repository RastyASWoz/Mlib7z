// PpmdEncoder.cpp — PPMd encoder wrapping C/Ppmd7.h
// Replaces: CPP/7zip/Compress/PpmdEncoder.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Alloc.h"
#include "Ppmd7.h"

namespace {

using namespace lib7z;

// IByteOut adapter — writes bytes to an internal buffer, flushed to SequentialWriter
struct ByteOutBuf {
    IByteOut vt;
    io::SequentialWriter* writer;
    std::vector<Byte> buf;
    SRes res; // write result
};

static void ByteOutBuf_Write(IByteOutPtr p, Byte b) {
    auto* self = Z7_CONTAINER_FROM_VTBL(p, ByteOutBuf, vt);
    if (self->res != SZ_OK)
        return;
    self->buf.push_back(b);
    if (self->buf.size() >= 65536) {
        auto wr = self->writer->writeExact(self->buf.data(), self->buf.size());
        if (!wr) {
            self->res = SZ_ERROR_WRITE;
            return;
        }
        self->buf.clear();
    }
}

static void InitByteOutBuf(ByteOutBuf* b, io::SequentialWriter* w) {
    b->vt.Write = ByteOutBuf_Write;
    b->writer = w;
    b->res = SZ_OK;
}

} // anonymous namespace

namespace lib7z::codec {

class PpmdEncoder : public ICoder {
    CPpmd7 _ppmd;
    bool _initialized;
    Byte _order;
    UInt32 _memSize;

  public:
    PpmdEncoder() : _initialized(false), _order(8), _memSize(UInt32(1) << 24) { Ppmd7_Construct(&_ppmd); }

    ~PpmdEncoder() override { Ppmd7_Free(&_ppmd, &g_BigAlloc); }

    auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult override {
        for (SizeT i = 0; i < count; i++) {
            switch (props[i].id) {
            case CoderPropID::Order:
                if (auto* v = std::get_if<UInt32>(&props[i].value)) {
                    if (*v < PPMD7_MIN_ORDER || *v > 32)
                        return ErrorCode::InvalidArg;
                    _order = (Byte)*v;
                }
                break;
            case CoderPropID::UsedMemorySize:
                if (auto* v = std::get_if<UInt32>(&props[i].value))
                    _memSize = *v;
                break;
            case CoderPropID::Level:
                if (auto* v = std::get_if<UInt32>(&props[i].value)) {
                    static const Byte kOrders[] = {3, 4, 4, 5, 5, 6, 8, 16, 24, 32};
                    int lev = (int)std::min(*v, UInt32(9));
                    _order = kOrders[lev];
                    _memSize = UInt32(1) << (lev + 19);
                }
                break;
            default:
                break;
            }
        }
        return {};
    }

    auto writeCoderProperties(io::SequentialWriter& outStream) -> VoidResult override {
        Byte props[5];
        props[0] = _order;
        props[1] = (Byte)(_memSize);
        props[2] = (Byte)(_memSize >> 8);
        props[3] = (Byte)(_memSize >> 16);
        props[4] = (Byte)(_memSize >> 24);
        return outStream.writeExact(props, 5);
    }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        if (!Ppmd7_Alloc(&_ppmd, _memSize, &g_BigAlloc))
            return ErrorCode::OutOfMemory;

        ByteOutBuf byteOut;
        InitByteOutBuf(&byteOut, &outStream);
        _ppmd.rc.enc.Stream = &byteOut.vt;

        Ppmd7z_Init_RangeEnc(&_ppmd);
        Ppmd7_Init(&_ppmd, _order);

        UInt64 processed = 0;
        Byte inBuf[65536];
        for (;;) {
            auto r = inStream.read(inBuf, sizeof(inBuf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;

            Ppmd7z_EncodeSymbols(&_ppmd, inBuf, inBuf + n);
            if (byteOut.res != SZ_OK)
                return ErrorCode::DataError;

            processed += n;
            if (progress) {
                UInt64 out = byteOut.buf.size();
                if (!progress->onProgress(&processed, &out))
                    return ErrorCode::ProgressAbort;
            }
        }

        Ppmd7z_Flush_RangeEnc(&_ppmd);
        // Flush remaining bytes
        if (!byteOut.buf.empty()) {
            Z7_TRY(outStream.writeExact(byteOut.buf.data(), byteOut.buf.size()));
        }
        return {};
    }
};

// Registration
static struct PpmdEncoderReg {
    PpmdEncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30401, "PPMd", 1, 1, false, true, false}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<PpmdEncoder>(); });
    }
} g_ppmdEncoderReg;

} // namespace lib7z::codec
