// Bcj2Encoder.cpp - BCJ2 (4-stream x86 filter) encoder
// Method ID: 0x303011B
// Uses C/Bcj2Enc.c for x86 branch conversion

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Bcj2.h"

#include <cstring>
#include <vector>

namespace lib7z::codec {
namespace {

class Bcj2Encoder : public ICoder {
  public:
    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress*) -> VoidResult override {
        // Read all input
        std::vector<Byte> src;
        Byte buf[65536];
        for (;;) {
            auto r = inStream.read(buf, sizeof(buf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (!n)
                break;
            src.insert(src.end(), buf, buf + n);
        }
        if (src.empty()) {
            // Output 4 empty streams
            Byte marker[20] = {};
            outStream.writeExact(marker, 20);
            return {};
        }

        // Initialize encoder
        CBcj2Enc enc;
        Bcj2Enc_Init(&enc);
        enc.src = src.data();
        enc.srcLim = src.data() + src.size();
        Bcj2Enc_SET_FileSize(&enc, src.size());
        enc.relatLimit = BCJ2_ENC_RELAT_LIMIT_DEFAULT;
        enc.finishMode = BCJ2_ENC_FINISH_MODE_END_STREAM;

        // Allocate output buffers for 4 streams
        // MAIN gets ~80-95% of input, CALL/JUMP get small portions, RC gets ~5-10%
        std::vector<Byte> outBufs[4];
        for (int s = 0; s < 4; s++)
            outBufs[s].resize(src.size() + 1024); // worst-case: slightly larger than input

        while (enc.state != BCJ2_ENC_STATE_FINISHED) {
            Byte* saveBufs[4];
            Byte* saveLims[4];
            for (int s = 0; s < 4; s++) {
                saveBufs[s] = enc.bufs[s];
                saveLims[s] = (Byte*)(enc.bufs[s] ? (enc.lims[s] - enc.bufs[s] + outBufs[s].data()) : nullptr);
                enc.bufs[s] = outBufs[s].data() + (enc.bufs[s] ? (enc.bufs[s] - saveBufs[s]) : 0);
                enc.lims[s] = outBufs[s].data() + outBufs[s].size();
            }
            Bcj2Enc_Encode(&enc);
            // Update progress into buffers
            for (int s = 0; s < 4; s++) {
                SizeT pos = (SizeT)(enc.bufs[s] - outBufs[s].data());
                if (pos >= outBufs[s].size()) {
                    outBufs[s].resize(outBufs[s].size() * 2);
                    enc.bufs[s] = outBufs[s].data() + pos;
                    enc.lims[s] = outBufs[s].data() + outBufs[s].size();
                }
            }
        }

        // Output: MAIN(4B len+data) + CALL(4B len+data) + JUMP(4B len+data) + RC(4B len+data)
        for (int s = 0; s < 4; s++) {
            SizeT pos = (SizeT)(enc.bufs[s] - outBufs[s].data());
            outBufs[s].resize(pos);
            Byte lenLE[4] = {(Byte)pos, (Byte)(pos >> 8), (Byte)(pos >> 16), (Byte)(pos >> 24)};
            Z7_TRY(outStream.writeExact(lenLE, 4));
            Z7_TRY(outStream.writeExact(outBufs[s].data(), pos));
        }

        return {};
    }
};

static struct Bcj2EncoderReg {
    Bcj2EncoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x303011B, "BCJ2", 4, 1, false, true, false}, nullptr,
            []() -> std::unique_ptr<ICoder> { return std::make_unique<Bcj2Encoder>(); });
    }
} g_bcj2EncReg;

} // namespace
} // namespace lib7z::codec
