// GzWriter.cpp — Gzip archive writer (header + Deflate + CRC32 trailer)
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"
#include "../WriterStream.h"
#include "7zCrc.h"

#include <cstring>
#include <ctime>
#include <vector>
#include <thread>
#include <algorithm>

namespace lib7z::archive {
namespace {

class GzWriter : public ArchiveWriter {
    UInt32 _level = 5;
    UInt32 _threads = std::min(8u, std::max(1u, std::thread::hardware_concurrency()));

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        if (count && (!names || !values)) return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < count; ++i) {
            if (names[i] == "mx") {
                const auto* level = std::get_if<UInt32>(&values[i]);
                if (!level || *level > 9)
                    return ErrorCode::InvalidArg;
                _level = *level;
            } else if (names[i] == "threads") {
                const auto* value = std::get_if<UInt32>(&values[i]);
                if (!value || !*value) return ErrorCode::InvalidArg;
                _threads = std::min(*value, UInt32{8});
            }
        }
        return {};
    }

    auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!outStream || numItems != 1 || !callback)
            return ErrorCode::InvalidArg;

        Int32 newData = 1, newProps = 1;
        UInt32 idx = 0;
        Z7_TRY(callback->getUpdateItemInfo(0, &newData, &newProps, &idx));
        std::unique_ptr<io::SequentialReader> inStream;
        Z7_TRY(callback->getStream(0, &inStream));
        if (!inStream)
            return ErrorCode::InvalidArg;

        auto encoder = core::CodecRegistry::instance().createEncoder(0x40108);
        if (!encoder)
            return ErrorCode::Unsupported;
        const codec::CoderProperty level{codec::CoderPropID::Level, _level};
        Z7_TRY(encoder->setProperties(&level, 1));
        Z7_TRY(encoder->setNumThreads(_threads));

        // Write gzip header
        Byte hdr[10] = {0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3}; // Deflate, no flags, Unix OS
        Z7_TRY(outStream->writeExact(hdr, 10));

        CrcGenerateTable();
        CheckedInput input(*inStream);
        Z7_TRY(encoder->code(input, *outStream, {}, {}, callback));

        // Write trailer: CRC32 + ISIZE
        Byte trailer[8];
        SetUi32(trailer, input.crc());
        SetUi32(trailer + 4, (UInt32)input.size());
        Z7_TRY(outStream->writeExact(trailer, 8));

        return callback->setOperationResult(0);
    }
};

static struct GzWReg {
    GzWReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"GZip", {"gz", "gzip", "tgz", "tpz"}, "gz", {0x1F, 0x8B}, 0, true, 0, "Gzip"},
            nullptr, // Reader registered by GzHandler.cpp
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<GzWriter>(); }, nullptr});
    }
} g_gzWReg;

} // anonymous namespace
} // namespace lib7z::archive
