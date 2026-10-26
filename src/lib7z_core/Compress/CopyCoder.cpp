// CopyCoder.cpp — Passthrough codec (method 0 = Store)
// Replaces: CPP/7zip/Compress/CopyCoder.cpp
// Used by every archive format for store-mode entries.

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include <cstring>

namespace lib7z::codec {

class CopyCoder : public ICoder {
  public:
    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64> inSize,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        Byte buf[65536];
        UInt64 processed = 0;
        UInt64 total = inSize.value_or(0);

        for (;;) {
            SizeT toRead = sizeof(buf);
            if (inSize.has_value()) {
                UInt64 rem = inSize.value() - processed;
                if (rem == 0)
                    break;
                if (rem < toRead)
                    toRead = (SizeT)rem;
            }

            auto r = inStream.read(buf, toRead);
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;

            Z7_TRY(outStream.writeExact(buf, n));
            processed += n;

            if (progress &&
                !progress->onProgress(inSize.has_value() ? &total : nullptr, inSize.has_value() ? &processed : nullptr))
                return ErrorCode::ProgressAbort;
        }
        return {};
    }
};

// Registration
static struct CopyCoderReg {
    CopyCoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x00, "Copy", 1, 1, false, true, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<CopyCoder>(); },
            []() -> std::unique_ptr<ICoder> { return std::make_unique<CopyCoder>(); });
    }
} g_copyCoderReg;

} // namespace lib7z::codec
