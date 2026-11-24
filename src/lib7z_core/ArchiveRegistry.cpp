// ArchiveRegistry.cpp — Implementation
#include "lib7z/core/ArchiveRegistry.h"

#include "Registration.h"

#include <algorithm>

namespace lib7z::core {

auto ArchiveRegistry::instance() -> ArchiveRegistry& {
    detail::ensureRegistrationObjectsLinked();
    static ArchiveRegistry reg;
    return reg;
}

auto ArchiveRegistry::add(ArchiveHandlerEntry entry) -> void {
    // Merge with existing entry if same name (e.g. writer+reader registration from separate files)
    for (auto& e : _entries) {
        if (e.info.name == entry.info.name) {
            if (!e.createWriter && entry.createWriter)
                e.createWriter = std::move(entry.createWriter);
            if (!e.createReader && entry.createReader)
                e.createReader = std::move(entry.createReader);
            if (entry.info.supportsWrite)
                e.info.supportsWrite = true;
            for (const auto& ext : entry.info.extensions) {
                if (std::find(e.info.extensions.begin(), e.info.extensions.end(), ext) == e.info.extensions.end()) {
                    e.info.extensions.push_back(ext);
                }
            }
            if (e.info.signature.empty() && !entry.info.signature.empty()) {
                e.info.signature = std::move(entry.info.signature);
                e.info.signatureOffset = entry.info.signatureOffset;
            }
            if (!e.isArc && entry.isArc)
                e.isArc = std::move(entry.isArc);
            return;
        }
    }
    _entries.push_back(std::move(entry));
}

auto ArchiveRegistry::formatCount() const -> SizeT {
    return _entries.size();
}

auto ArchiveRegistry::formatInfo(SizeT index) const -> const archive::ArchiveFormatInfo& {
    return _entries[index].info;
}

auto ArchiveRegistry::createReader(const std::string& formatName) -> std::unique_ptr<archive::ArchiveReader> {
    for (auto& e : _entries) {
        if (e.info.name == formatName && e.createReader) {
            return e.createReader();
        }
    }
    return nullptr;
}

auto ArchiveRegistry::createWriter(const std::string& formatName) -> std::unique_ptr<archive::ArchiveWriter> {
    for (auto& e : _entries) {
        if (e.info.name == formatName && e.createWriter) {
            return e.createWriter();
        }
    }
    return nullptr;
}

auto ArchiveRegistry::findByExtension(const std::string& ext) const -> const ArchiveHandlerEntry* {
    for (auto& e : _entries) {
        for (auto& ex : e.info.extensions) {
            if (ex == ext)
                return &e;
        }
    }
    return nullptr;
}

auto ArchiveRegistry::findWriterByExtension(const std::string& ext) const -> const ArchiveHandlerEntry* {
    // First pass: prefer entries that have a writer
    for (auto& e : _entries) {
        if (!e.createWriter)
            continue;
        for (auto& ex : e.info.extensions) {
            if (ex == ext)
                return &e;
        }
    }
    // Fallback: any extension match (reader-only)
    return findByExtension(ext);
}

auto ArchiveRegistry::findByName(const std::string& name) const -> const ArchiveHandlerEntry* {
    for (auto& e : _entries) {
        if (e.info.name == name)
            return &e;
    }
    return nullptr;
}

auto ArchiveRegistry::findBySignature(const Byte* data, size_t size) const -> const ArchiveHandlerEntry* {
    if (!data || !size)
        return nullptr;
    for (auto& e : _entries) {
        if (e.isArc && e.info.signature.size() <= size) {
            Int32 result = e.isArc(data, size);
            if (result == 1)
                return &e;
        }
    }
    for (const auto& e : _entries) {
        if (e.isArc || e.info.signature.empty())
            continue;
        SizeT offset = e.info.signatureOffset;
        if (offset <= size && e.info.signature.size() <= size - offset &&
            std::equal(e.info.signature.begin(), e.info.signature.end(), data + offset))
            return &e;
    }
    return nullptr;
}

} // namespace lib7z::core
