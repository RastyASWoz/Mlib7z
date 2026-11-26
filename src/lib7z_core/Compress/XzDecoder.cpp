// XzDecoder.cpp — XZ / TXZ decoder wrapping C/Xz.h
// Replaces: CPP/7zip/Compress/XzDecoder.cpp
// Method ID: 0x30501 (XZ)

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"
#include "Alloc.h"
#include "Xz.h"
#include "XzCrc64.h"

#include <algorithm>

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

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        // Ensure CRC tables are initialized before calling XzUnpacker_Code
        CrcGenerateTable();
        Crc64GenerateTable();

        XzUnpacker_Init(&_xp);

        Byte inBuf[65536];
        Byte outBuf[65536];
        SizeT position = 0, available = 0;
        UInt64 consumed = 0, written = 0;
        bool finished = false;
        if (progress && !progress->onProgress(&consumed, &written))
            return ErrorCode::ProgressAbort;

        for (;;) {
            if (position == available && !finished) {
                SizeT request = sizeof(inBuf);
                if (inSize)
                    request = (SizeT)std::min<UInt64>(request, *inSize - consumed);
                position = available = 0;
                if (request) {
                    auto result = inStream.read(inBuf, request);
                    if (!result)
                        return result.error();
                    available = result.value();
                    if (!available && inSize)
                        return ErrorCode::UnexpectedEnd;
                }
                finished = !available || (inSize && available == *inSize - consumed);
            }
            if (finished && position == available && XzUnpacker_IsStreamWasFinished(&_xp))
                return {};

            SizeT destLen = sizeof(outBuf);
            SizeT srcLen = available - position;
            ECoderStatus status;
            SRes result =
                XzUnpacker_Code(&_xp, outBuf, &destLen, inBuf + position, &srcLen, finished, CODER_FINISH_ANY, &status);
            if (result != SZ_OK)
                return ErrorCode::DataError;
            if (!srcLen && !destLen)
                return ErrorCode::UnexpectedEnd;

            position += srcLen;
            consumed += srcLen;
            if (destLen) {
                Z7_TRY(outStream.writeExact(outBuf, destLen));
                written += destLen;
            }
            if (progress && !progress->onProgress(&consumed, &written))
                return ErrorCode::ProgressAbort;
        }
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
