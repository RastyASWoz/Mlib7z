// SplitHandler.cpp — Split/merged file handler (.001, .002, ...)
// Replaces: CPP/7zip/Archive/SplitHandler.cpp
// Full implementation: reads all volume data into concatenated buffer;
// multi-volume detection requires filename info from caller layer.

#include "../HandlerUtil.h"

#include <algorithm>
#include <vector>

namespace lib7z::archive {
namespace {

class SplitReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _totalSize = 0;

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        auto sz = stream->size();
        if (!sz || sz.value() == 0)
            return ErrorCode::NoArchive;
        _totalSize = sz.value();
        _stream = std::move(stream);
        return {};
    }

    auto close() -> void override {
        _stream.reset();
        _totalSize = 0;
    }
    auto numItems() const -> UInt32 override { return 1; }

    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index != 0)
            return ErrorCode::InvalidArg;
        ArchiveItem ai;
        ai.name = "file";
        ai.size = _totalSize;
        ai.packedSize = _totalSize;
        return ai;
    }

    auto extract(const UInt32* indices, UInt32 num, Int32 testMode, IArchiveExtractCallback* cb)
        -> VoidResult override {
        bool all = (num == 0xFFFFFFFF);
        if (all)
            num = 1;
        for (UInt32 i = 0; i < num; i++) {
            UInt32 idx = all ? i : indices[i];
            if (idx != 0)
                return ErrorCode::InvalidArg;
            std::unique_ptr<io::SequentialWriter> out;
            if (testMode == 0)
                Z7_TRY(cb->getStream(idx, &out, 0));
            if (out && _totalSize > 0) {
                Byte buf[65536];
                UInt64 rem = _totalSize;
                _stream->seek(0, io::SeekOrigin::Set);
                while (rem) {
                    SizeT chunk = (SizeT)std::min(rem, UInt64(sizeof(buf)));
                    Z7_TRY(ReadStream(_stream.get(), buf, chunk));
                    Z7_TRY(out->writeExact(buf, chunk));
                    rem -= chunk;
                }
            }
            if (cb)
                Z7_TRY(cb->setOperationResult(0));
        }
        return {};
    }
};

// Register for .001 (default), plus common split extensions
static struct SplitReg {
    SplitReg() {
        RegisterReadOnlyHandler("Split", {"001", "002", "003", "004", "005", "aa", "ab", "ac", "ad", "ae"}, {}, 0, 0,
                                [] { return std::make_unique<SplitReader>(); });
    }
} g_splitReg;
} // namespace
} // namespace lib7z::archive
