// FileStream.cpp — Out-of-line destructors for PIMPL-bound stream adapters
// These must be defined here (not in header) because FileReader/FileWriter
// use PIMPL with incomplete types in the header.
#include "lib7z/io/FileStream.h"
#include <mutex>
#include <unordered_map>

namespace lib7z::io {
namespace {
struct ReaderClones {
    std::mutex mutex;
    std::unordered_map<const RandomAccessReader*, ReaderCloneFactory> factories;
};
auto readerClones() -> ReaderClones& {
    static ReaderClones registry;
    return registry;
}
} // namespace

auto registerReaderClone(const RandomAccessReader& reader, ReaderCloneFactory factory) -> void {
    auto& registry = readerClones();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.factories.insert_or_assign(&reader, factory);
}
auto unregisterReaderClone(const RandomAccessReader& reader) noexcept -> void {
    auto& registry = readerClones();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.factories.erase(&reader);
}
auto cloneReader(const RandomAccessReader& reader) -> std::unique_ptr<RandomAccessReader> {
    ReaderCloneFactory factory = nullptr;
    {
        auto& registry = readerClones();
        std::lock_guard<std::mutex> lock(registry.mutex);
        const auto found = registry.factories.find(&reader);
        if (found != registry.factories.end()) factory = found->second;
    }
    // Release before calling the factory: composite readers clone recursively.
    return factory ? factory(reader) : nullptr;
}

FileInStream::FileInStream() { registerReaderClone(*this); }
FileInStream::FileInStream(FileReader&& file) : _file(std::move(file)) { registerReaderClone(*this); }
FileInStream::~FileInStream() { unregisterReaderClone(*this); }

FileOutStream::FileOutStream() = default;
FileOutStream::FileOutStream(FileWriter&& file) : _file(std::move(file)) {}
FileOutStream::~FileOutStream() = default;

} // namespace lib7z::io
