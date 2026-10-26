// lib7z/core/ArchiveRegistry.h — Archive format registration
// Replaces: GUID-based CreateArchiver / CreateObject / GetHandlerProperty
//   CPP/7zip/Archive/ArchiveExports.cpp
//   CPP/7zip/Common/RegisterArc.h

#ifndef LIB7Z_CORE_ARCHIVEREGISTRY_H
#define LIB7Z_CORE_ARCHIVEREGISTRY_H

#include "lib7z/archive/Archive.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace lib7z::core {

struct ArchiveHandlerEntry {
    archive::ArchiveFormatInfo info;

    std::function<std::unique_ptr<archive::ArchiveReader>()> createReader;
    std::function<std::unique_ptr<archive::ArchiveWriter>()> createWriter;

    // Signature detection
    std::function<Int32(const Byte* data, size_t size)> isArc;
};

class ArchiveRegistry {
  public:
    static auto instance() -> ArchiveRegistry&;

    auto add(ArchiveHandlerEntry entry) -> void;

    auto formatCount() const -> SizeT;
    auto formatInfo(SizeT index) const -> const archive::ArchiveFormatInfo&;

    auto createReader(const std::string& formatName) -> std::unique_ptr<archive::ArchiveReader>;
    auto createWriter(const std::string& formatName) -> std::unique_ptr<archive::ArchiveWriter>;

    auto findByExtension(const std::string& ext) const -> const ArchiveHandlerEntry*;
    auto findWriterByExtension(const std::string& ext) const -> const ArchiveHandlerEntry*;
    auto findByName(const std::string& name) const -> const ArchiveHandlerEntry*;
    auto findBySignature(const Byte* data, size_t size) const -> const ArchiveHandlerEntry*;

  private:
    std::vector<ArchiveHandlerEntry> _entries;
};

} // namespace lib7z::core

#endif // LIB7Z_CORE_ARCHIVEREGISTRY_H
