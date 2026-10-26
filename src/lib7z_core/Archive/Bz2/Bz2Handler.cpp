// Bz2Handler.cpp — Bzip2 handler (.bz2)
// Decompresses a single .bz2 stream using the BZip2 decoder via CodecRegistry (0x40202).
// Pattern: see GzHandler.cpp
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "../HandlerUtil.h"

#include <vector>

namespace lib7z::archive {
namespace {

class Bz2Reader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _packSize = 0;
    std::string _defaultName = "file";

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names[i] == "defaultName") {
                if (auto value = std::get_if<std::string>(&values[i]))
                    _defaultName = *value;
            }
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Byte sig[3];
        auto r = stream->read(sig, 3);
        if (!r || r.value() < 3)
            return ErrorCode::NoArchive;
        if (sig[0] != 'B' || sig[1] != 'Z' || sig[2] != 'h')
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

        IntegrityWriter checked(out.get());
        if (_packSize > 0) {
            // Read the entire compressed .bz2 stream (BZh header + blocks + footer)
            std::vector<Byte> compressed((SizeT)_packSize);
            auto rd = _stream->readAt(0, compressed.data(), (SizeT)_packSize);
            if (!rd || rd.value() < _packSize)
                return ErrorCode::DataError;

            // Create BZip2 decoder via CodecRegistry (method ID 0x40202)
            auto decoder = core::CodecRegistry::instance().createDecoder(0x40202);
            if (!decoder)
                return ErrorCode::NotImplemented;

            // Decompress
            io::MemoryReader memIn(compressed.data(), compressed.size());
            auto result = decoder->code(memIn, checked, _packSize, {}, cb);
            if (!result)
                return result.error();
        }
        if (cb)
            Z7_TRY(cb->setOperationResult(0));
        return {};
    }
};

static struct Bz2Reg {
    Bz2Reg() {
        RegisterReadOnlyHandler("BZip2", {"bz2", "bzip2", "tbz2", "tbz"}, {'B', 'Z', 'h'}, 0, 0,
                                [] { return std::make_unique<Bz2Reader>(); });
    }
} g_bz2Reg;
} // namespace
} // namespace lib7z::archive
void __bz2_handler_anchor() {}
