// XzHandler.cpp — XZ handler (.xz, .txz)
// Replaces: CPP/7zip/Archive/XzHandler.cpp

#include "../HandlerUtil.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/SubStream.h"

#include <algorithm>
#include <thread>

namespace lib7z::archive {
namespace {

// ---- Null sink for test-mode decompression verification ----
class NullWriter : public io::SequentialWriter {
public:
    auto write(const Byte*, SizeT size) -> Result<SizeT> override {
        return size;
    }
};

class XzReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _packSize = 0;
    std::string _defaultName = "file";

public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names[i] == "defaultName") {
                if (auto value = std::get_if<std::string>(&values[i])) _defaultName = *value;
            }
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*,
              IArchiveOpenCallback*) -> VoidResult override {
        Byte sig[6];
        auto r = stream->read(sig, 6);
        if (!r || r.value() < 6) return ErrorCode::NoArchive;
        if (sig[0] != 0xFD || sig[1] != '7' || sig[2] != 'z'
            || sig[3] != 'X' || sig[4] != 'Z' || sig[5] != 0)
            return ErrorCode::NoArchive;
        auto sz = stream->size();
        _packSize = sz.value_or(0);
        _stream = std::move(stream);
        return {};
    }

    auto close() -> void override { _stream.reset(); _packSize = 0; }
    auto numItems() const -> UInt32 override { return 1; }

    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index != 0) return ErrorCode::InvalidArg;
        ArchiveItem ai;
        ai.name = _defaultName; ai.packedSize = _packSize;
        return ai;
    }

    auto extract(const UInt32* indices, UInt32 num, Int32 testMode,
                 IArchiveExtractCallback* cb) -> VoidResult override {
        UInt32 idx = (num == 0xFFFFFFFF) ? 0 : (num > 0 ? indices[0] : 0);
        if (idx != 0) return ErrorCode::InvalidArg;

        std::unique_ptr<io::SequentialWriter> out;
        if (testMode == 0) Z7_TRY(cb->getStream(idx, &out, 0));

        if (!_packSize) {
            if (cb) Z7_TRY(cb->setOperationResult(0));
            return {};
        }

        // Obtain the XZ decoder (Method ID 0x30501, registered by XzDecoder.cpp)
        auto decoder = core::CodecRegistry::instance().createDecoder(0x30501);
        if (!decoder) {
            if (cb) Z7_TRY(cb->setOperationResult(1)); // UnsupportedMethod
            return ErrorCode::NotImplemented;
        }
        if (_packSize >= (UInt64{256} << 10)) {
            Z7_TRY(decoder->setNumThreads(std::max(1u, std::thread::hardware_concurrency())));
            if constexpr (sizeof(size_t) == 8)
                Z7_TRY(decoder->setMemLimit(UInt64{4} << 30));
        }

        io::SubReader input(*_stream, 0, _packSize);
        NullWriter sink;
        io::SequentialWriter& destination = out ? *out : sink;
        auto result = decoder->code(input, destination, _packSize, {}, cb);
        if (!result) {
            if (cb && result.error() != ErrorCode::ProgressAbort) Z7_TRY(cb->setOperationResult(2));
            return result;
        }

        if (cb) Z7_TRY(cb->setOperationResult(0)); // OK
        return {};
    }
};

static struct XzReg { XzReg() {
    RegisterReadOnlyHandler("XZ", {"xz","txz"},
        {0xFD,'7','z','X','Z',0}, 0, 0, []{ return std::make_unique<XzReader>(); });
}} g_xzReg;
} // anon namespace
} // namespace lib7z::archive
