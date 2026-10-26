// HandlerUtil.h — Utility functions for archive handler migration
// Replaces: CPP/7zip/Common/StreamUtils.h

#ifndef LIB7Z_ARCHIVE_HANDLERUTIL_H
#define LIB7Z_ARCHIVE_HANDLERUTIL_H

#include "lib7z/archive/Archive.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/Stream.h"

#include "7zCrc.h"

#include <cstring>
#include <vector>

namespace lib7z::archive {

// A null destination still decodes and checks data in archive test mode.
class IntegrityWriter : public io::SequentialWriter {
    io::SequentialWriter* _destination;
    UInt32 _crc = CRC_INIT_VAL;
    UInt64 _size = 0;

  public:
    explicit IntegrityWriter(io::SequentialWriter* destination) : _destination(destination) {
        static const bool initialized = [] {
            CrcGenerateTable();
            return true;
        }();
        (void)initialized;
    }
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        SizeT written = size;
        if (_destination) {
            auto result = _destination->write(data, size);
            if (!result)
                return result.error();
            written = result.value();
        }
        _crc = CrcUpdate(_crc, data, written);
        _size += written;
        return written;
    }
    auto size() const -> UInt64 { return _size; }
    auto crc() const -> UInt32 { return CRC_GET_DIGEST(_crc); }
};

// Read exactly (size) bytes from stream at current position
inline auto ReadStream(io::RandomAccessReader* stream, void* data, size_t size) -> VoidResult {
    return stream->readExact(static_cast<Byte*>(data), size);
}

// Read exactly (size) bytes, return false (not error) if not enough data
inline auto ReadStream_FALSE(io::RandomAccessReader* stream, void* data, size_t size) -> bool {
    auto r = stream->read(static_cast<Byte*>(data), size);
    return r.has_value() && r.value() == size;
}

// Register a read-only handler
inline void RegisterReadOnlyHandler(const std::string& name, const std::vector<std::string>& extensions,
                                    const std::vector<Byte>& signature, UInt32 signatureOffset, UInt32 flags,
                                    std::function<std::unique_ptr<ArchiveReader>()> createReader) {
    ArchiveFormatInfo info;
    info.name = name;
    info.extensions = extensions;
    info.signature = signature;
    info.signatureOffset = signatureOffset;
    info.flags = flags;
    info.supportsWrite = false;

    core::ArchiveRegistry::instance().add(
        core::ArchiveHandlerEntry{std::move(info), std::move(createReader), nullptr, nullptr});
}

} // namespace lib7z::archive

#endif
