// ZstdHandler.cpp — Zstandard handler (.zst)
// Replaces: CPP/7zip/Archive/ZstdHandler.cpp

#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"

#include <vector>

namespace lib7z::archive {
namespace {

class ZstdReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _packSize = 0;
    std::string _defaultName = "file";

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names[i] == "defaultName")
                if (auto name = std::get_if<std::string>(&values[i]))
                    _defaultName = *name;
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Byte sig[4];
        auto r = stream->read(sig, 4);
        if (!r || r.value() < 4)
            return ErrorCode::NoArchive;
        if (GetUi32(sig) != 0xFD2FB528 && (GetUi32(sig) & 0xFFFFFFF0) != 0x184D2A50)
            return ErrorCode::NoArchive;
        auto sz = stream->size();
        _packSize = sz.value_or(0);
        _stream = std::move(stream);
        return {};
    }

    auto close() -> void override {
        _stream.reset();
        _packSize = 0;
    }
    auto numItems() const -> UInt32 override { return 1; }

    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index != 0)
            return ErrorCode::InvalidArg;
        ArchiveItem ai;
        ai.name = _defaultName;
        ai.packedSize = _packSize;
        return ai;
    }

    auto extract(const UInt32* indices, UInt32 num, Int32 testMode, IArchiveExtractCallback* cb)
        -> VoidResult override {
        UInt32 idx = (num == 0xFFFFFFFF) ? 0 : (num > 0 ? indices[0] : 0);
        if (idx != 0)
            return ErrorCode::InvalidArg;
        std::unique_ptr<io::SequentialWriter> out;
        if (testMode == 0)
            Z7_TRY(cb->getStream(idx, &out, 0));
        if (!num)
            return {};
        if (!_stream || !_packSize)
            return ErrorCode::DataError;
        std::vector<Byte> encoded((SizeT)_packSize);
        auto read = _stream->readAt(0, encoded.data(), encoded.size());
        if (!read || read.value() != encoded.size())
            return ErrorCode::UnexpectedEnd;
        auto decoder = core::CodecRegistry::instance().createDecoder(0x4F71101);
        if (!decoder)
            return ErrorCode::Unsupported;
        io::MemoryReader input(encoded);
        IntegrityWriter checked(out.get());
        Z7_TRY(decoder->code(input, checked, encoded.size(), {}, nullptr));
        if (cb)
            Z7_TRY(cb->setOperationResult(0));
        return {};
    }
};

static struct ZstdReg {
    ZstdReg() {
        RegisterReadOnlyHandler("Zstd", {"zst", "tzst"}, {0x28, 0xB5, 0x2F, 0xFD}, 0, 0,
                                [] { return std::make_unique<ZstdReader>(); });
        RegisterReadOnlyHandler("Zstd2", {"zst", "tzst"}, {0x28, 0xB5, 0x2F, 0xFD}, 0, 0,
                                [] { return std::make_unique<ZstdReader>(); });
    }
} g_zstdReg;
} // namespace
} // namespace lib7z::archive
