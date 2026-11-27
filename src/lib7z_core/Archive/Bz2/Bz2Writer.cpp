// Bz2Writer.cpp — BZip2 archive writer
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"

#include "../HandlerUtil.h"

#include <algorithm>
#include <thread>

namespace lib7z::archive {
namespace {

class Bz2Writer : public ArchiveWriter {
    UInt32 _level = 9;
    UInt32 _threads = 0;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i) {
            if (names[i] == "mx") {
                const auto* level = std::get_if<UInt32>(&values[i]);
                if (!level || *level > 9)
                    return ErrorCode::InvalidArg;
                _level = *level;
            } else if (names[i] == "mt") {
                if (const auto* t = std::get_if<UInt32>(&values[i]))
                    _threads = *t;
                else if (const auto* b = std::get_if<bool>(&values[i]))
                    _threads = *b ? 0 : 1;
            }
        }
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 n, IArchiveUpdateCallback* cb)
        -> VoidResult override {
        if (!out || n != 1 || !cb)
            return ErrorCode::InvalidArg;
        Int32 newData = 1, newProps = 1;
        UInt32 index = 0;
        Z7_TRY(cb->getUpdateItemInfo(0, &newData, &newProps, &index));
        std::unique_ptr<io::SequentialReader> in;
        Z7_TRY(cb->getStream(0, &in));
        if (!in)
            return ErrorCode::InvalidArg;

        auto encoder = core::CodecRegistry::instance().createEncoder(0x40202);
        if (!encoder)
            return ErrorCode::Unsupported;
        const UInt32 threads = _threads > 0 ? _threads : std::max(1u, std::thread::hardware_concurrency());
        const codec::CoderProperty level{codec::CoderPropID::Level, _level};
        Z7_TRY(encoder->setProperties(&level, 1));
        Z7_TRY(encoder->setNumThreads(threads));
        Z7_TRY(encoder->code(*in, *out, {}, {}, cb));
        return cb->setOperationResult(0);
    }
};

static struct Bz2WReg {
    Bz2WReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"BZip2", {"bz2", "bzip2"}, "bz2", {'B', 'Z', 'h'}, 0, true, 0, "BZip2"}, nullptr,
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<Bz2Writer>(); }, nullptr});
    }
} _bz2w;

} // namespace
} // namespace lib7z::archive
void __bz2_writer_anchor() {}
