// ZlibDecoder.cpp — Zlib decoder (RFC 1950: zlib header + deflate + Adler32)
// Replaces: CPP/7zip/Compress/ZlibDecoder.cpp
// Method ID: 0x40105

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

static UInt32 adler32(UInt32 adler, const Byte* data, SizeT size) {
    UInt32 a = adler & 0xFFFF, b = adler >> 16;
    for (SizeT i = 0; i < size; i++) {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

class ZlibDecoder : public ICoder {
  public:
    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress*) -> VoidResult override {
        // Read all input
        std::vector<Byte> input;
        Byte b[65536];
        for (;;) {
            auto r = inStream.read(b, sizeof(b));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            input.insert(input.end(), b, b + n);
        }
        if (input.size() < 6)
            return ErrorCode::DataError;

        // Check zlib header
        Byte cmf = input[0], flg = input[1];
        if ((cmf & 0x0F) != 8)
            return ErrorCode::DataError; // deflate only
        if (((UInt32(cmf) << 8) | flg) % 31 != 0)
            return ErrorCode::DataError;
        if (flg & 0x20)
            return ErrorCode::DataError; // preset dict not supported

        // Check Adler32 at the end
        UInt32 storedAdler = (UInt32(input[input.size() - 4]) << 24) | (UInt32(input[input.size() - 3]) << 16) |
                             (UInt32(input[input.size() - 2]) << 8) | UInt32(input[input.size() - 1]);

        // Decompress with Deflate
        auto dec = core::CodecRegistry::instance().createDecoder(0x40108);
        if (!dec)
            return ErrorCode::NotImplemented;

        // MemoryWriter to capture output + compute Adler32
        std::vector<Byte> output;
        io::MemoryWriter mw;
        io::MemoryReader mr(input.data() + 2, input.size() - 6);
        auto res = dec->code(mr, mw, input.size() - 6, {}, nullptr);
        if (!res)
            return res.error();
        output = std::move(mw.buffer());

        // Verify Adler32
        UInt32 calcAdler = adler32(1, output.data(), output.size());
        if (calcAdler != storedAdler)
            return ErrorCode::CRCError;

        if (!output.empty())
            Z7_TRY(outStream.writeExact(output.data(), output.size()));
        return {};
    }
};

} // anonymous namespace

static struct ZlibDecoderReg {
    ZlibDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x40105, "Zlib", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<ZlibDecoder>(); }, nullptr);
    }
} g_zlibDecoderReg;

} // namespace lib7z::codec
