// XzDecoder.cpp — XZ / TXZ decoder wrapping C/Xz.h
// Replaces: CPP/7zip/Compress/XzDecoder.cpp
// Method ID: 0x30501 (XZ)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"
#include "Alloc.h"
#include "Xz.h"
#include "XzCrc64.h"

#include <cstring>
#include <vector>

// C stream adapters not needed — XzUnpacker_CodeFull works directly on buffers
// Kept for reference if streaming XZ decode is needed later.

namespace lib7z::codec {

class XzDecoder : public ICoder {
    CXzUnpacker _xp;
    bool _allocated;
    bool _finishStream;

  public:
    XzDecoder() : _allocated(false), _finishStream(false) {
        XzUnpacker_Construct(&_xp, &g_Alloc);
        _allocated = true;
    }
    ~XzDecoder() override {
        if (_allocated)
            XzUnpacker_Free(&_xp);
    }

    auto setFinishMode(UInt32 fm) -> VoidResult override {
        _finishStream = (fm != 0);
        return {};
    }

    auto setDecoderProperties(const Byte*, SizeT) -> VoidResult override { return {}; }

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress*) -> VoidResult override {
        // Ensure CRC tables are initialized before calling XzUnpacker_Code
        CrcGenerateTable();
        Crc64GenerateTable();

        XzUnpacker_Init(&_xp);

        // Read all input
        std::vector<Byte> src;
        Byte b[65536];
        for (;;) {
            auto r = inStream.read(b, sizeof(b));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            src.insert(src.end(), b, b + n);
        }

        // Decompress using partial-output-buffer interface.
        // Loop continues until the stream is fully decoded, even after
        // all input is consumed (XzUnpacker_Code may buffer compressed
        // data internally and need multiple output-buffer flushes).
        SizeT srcPos = 0;
        Byte outBuf[65536];
        ECoderFinishMode finishMode = CODER_FINISH_ANY;

        while (srcPos < src.size() || !XzUnpacker_IsStreamWasFinished(&_xp)) {
            SizeT destLen = sizeof(outBuf);
            SizeT srcLen = src.size() - srcPos;
            ECoderStatus status;

            SRes res = XzUnpacker_Code(&_xp, outBuf, &destLen, src.data() + srcPos, &srcLen, True, finishMode, &status);

            srcPos += srcLen;

            if (destLen > 0)
                Z7_TRY(outStream.writeExact(outBuf, destLen));

            if (res != SZ_OK)
                return ErrorCode::DataError;
            if (srcLen == 0 && destLen == 0)
                return ErrorCode::UnexpectedEnd;
        }

        return {};
    }
};

static struct XzDecoderReg {
    XzDecoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x30501, "XZ", 1, 1, false, false, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<XzDecoder>(); }, nullptr);
    }
} g_xzDecoderReg;

} // namespace lib7z::codec
