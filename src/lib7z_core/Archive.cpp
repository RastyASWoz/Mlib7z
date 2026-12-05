// Archive.cpp — Modern C++17 facade implementation for Mlib7z

#include "lib7z/archive/Archive.h"
#include "lib7z/archive/ConcurrentExtract.h"

#include "lib7z/archive/VolumeResolver.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/FormatDetector.h"
#include "lib7z/io/ConcatenatedStream.h"
#include "lib7z/io/FileStream.h"
#include <cstring>
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/SubStream.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/text/Encoding.h"
#include "lib7z/time/FileTime.h"

#include "Progress.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <filesystem>
#include <iterator>
#include <limits>
#include <memory>
#include <map>
#include <new>
#include <stdexcept>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <vector>

#ifndef _WIN32
    #include <fcntl.h>
    #include <sys/stat.h>
#endif

namespace lib7z::archive {
namespace {
struct ConcurrentCallbacks {
    std::mutex mutex;
    std::unordered_map<IArchiveExtractCallback*, IArchiveConcurrentExtractCallback*> callbacks;
};
auto concurrentCallbacks() -> ConcurrentCallbacks& {
    static ConcurrentCallbacks registry;
    return registry;
}
} // namespace

IArchiveConcurrentExtractCallback::IArchiveConcurrentExtractCallback(IArchiveExtractCallback* callback)
    : _callback(callback) {
    auto& registry = concurrentCallbacks();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.callbacks.emplace(callback, this);
}
IArchiveConcurrentExtractCallback::~IArchiveConcurrentExtractCallback() {
    auto& registry = concurrentCallbacks();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.callbacks.erase(_callback);
}
auto IArchiveConcurrentExtractCallback::find(IArchiveExtractCallback* callback) -> IArchiveConcurrentExtractCallback* {
    auto& registry = concurrentCallbacks();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto found = registry.callbacks.find(callback);
    return found == registry.callbacks.end() ? nullptr : found->second;
}
} // namespace lib7z::archive

namespace mlib7z {

namespace {

// Keep logical paths unchanged for traversal checks; normalize only at OS calls.
auto nativePath(const std::filesystem::path& path) -> std::filesystem::path {
#ifdef _WIN32
    if (path.native().compare(0, 4, L"\\\\?\\") == 0) {
        auto value = path.native();
        std::replace(value.begin(), value.end(), L'/', L'\\');
        return std::filesystem::path(value);
    }
    if (path.native().size() >= 240) {
        auto absolute = std::filesystem::absolute(path).lexically_normal();
        absolute.make_preferred();
        const auto& value = absolute.native();
        if (value.size() >= 3 && value[1] == L':' && value[2] == L'\\')
            return std::filesystem::path(L"\\\\?\\" + value);
        if (value.compare(0, 2, L"\\\\") == 0)
            return std::filesystem::path(L"\\\\?\\UNC\\" + value.substr(2));
    }
#endif
    return path;
}

// Memory extraction is bounded even if a corrupt entry understates its size.
constexpr uint64_t kMaxMemoryExtractSize = uint64_t{1} << 30;

auto openInput(const lib7z::archive::VolumeResolveResult& resolved)
    -> Result<std::unique_ptr<lib7z::io::RandomAccessReader>> {
    if (resolved.isMultiVolume) {
        auto stream = std::make_unique<lib7z::io::ConcatenatedReader>();
        for (const auto& path : resolved.volumes) {
            auto file = std::make_unique<lib7z::io::FileInStream>();
            Z7_TRY(file->open(path.u8string().c_str()));
            std::unique_ptr<lib7z::io::RandomAccessReader> volume = std::move(file);
            if (stream->volumeCount() == 0 && resolved.firstVolumeOffset)
                volume = std::make_unique<lib7z::io::OffsetSubStream>(std::move(volume), resolved.firstVolumeOffset);
            Z7_TRY(stream->append(std::move(volume)));
        }
        return std::unique_ptr<lib7z::io::RandomAccessReader>(std::move(stream));
    }
    auto file = std::make_unique<lib7z::io::FileInStream>();
    Z7_TRY(file->open(resolved.volumes.front().u8string().c_str()));
    return std::unique_ptr<lib7z::io::RandomAccessReader>(std::move(file));
}

class ExtractCallback : public lib7z::archive::IArchiveExtractCallback {
  public:
    auto setOperationResult(lib7z::Int32 result) -> VoidResult override {
        return result == 0 ? VoidResult{} : VoidResult{ErrorCode::DataError};
    }
};

class CountingExtractCallback : public lib7z::archive::IArchiveExtractCallback {
    const Archive& _archive;
    ErrorPolicy _policy;
    ExtractResult _result;
    std::string _currentName;
    bool _failed = false;
    bool _completed = false;

  public:
    explicit CountingExtractCallback(const Archive& archive, ErrorPolicy policy = ErrorPolicy::SkipAndContinue)
        : _archive(archive), _policy(policy) {}

    auto beginItem(lib7z::UInt32 index) -> void {
        const auto entry = _archive.item(index);
        _currentName = entry ? entry->name : std::string{};
        _failed = false;
        _completed = false;
    }

    auto failItem(ErrorCode error) -> VoidResult {
        if (!_failed) {
            if (_completed)
                --_result.okCount;
            ++_result.errCount;
            _result.failedFiles.push_back(_currentName);
            _failed = true;
        }
        return _policy == ErrorPolicy::SkipAndContinue ? VoidResult{} : VoidResult{error};
    }

    auto getStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialWriter>* output, lib7z::Int32)
        -> VoidResult override {
        output->reset();
        beginItem(index);
        return {};
    }

    auto setOperationResult(lib7z::Int32 result) -> VoidResult override {
        if (result != 0)
            return failItem(ErrorCode::DataError);
        if (!_failed && !_completed)
            ++_result.okCount;
        _completed = true;
        return {};
    }

    auto okCount() const -> size_t { return _result.okCount; }
    auto errCount() const -> size_t { return _result.errCount; }
    auto result() const -> const ExtractResult& { return _result; }
};

// Readers own the returned stream, while the callback retains the memory buffer.
class MemoryOutput : public lib7z::io::SequentialWriter {
    lib7z::io::MemoryWriter& _writer;
    uint64_t _limit;
    bool& _limitExceeded;

  public:
    MemoryOutput(lib7z::io::MemoryWriter& writer, uint64_t limit, bool& limitExceeded)
        : _writer(writer), _limit(limit), _limitExceeded(limitExceeded) {}

    auto write(const lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        if (size > _limit - _writer.size()) {
            _limitExceeded = true;
            return ErrorCode::OutOfMemory;
        }
        return _writer.write(data, size);
    }
};

class MemoryExtractCallback : public ExtractCallback {
    lib7z::UInt32 _target;
    uint64_t _limit;
    bool _limitExceeded = false;
    std::unique_ptr<lib7z::io::MemoryWriter> _writer;

  public:
    MemoryExtractCallback(lib7z::UInt32 target, uint64_t limit) : _target(target), _limit(limit) {}

    auto getStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialWriter>* output, lib7z::Int32 mode)
        -> VoidResult override {
        output->reset();
        if (mode == 0 && index == _target) {
            _writer = std::make_unique<lib7z::io::MemoryWriter>();
            *output = std::make_unique<MemoryOutput>(*_writer, _limit, _limitExceeded);
        }
        return {};
    }

    auto takeBuffer() -> std::vector<uint8_t> { return _writer ? _writer->takeBuffer() : std::vector<uint8_t>{}; }
    auto limitExceeded() const -> bool { return _limitExceeded; }
};

auto safeRelativePath(std::string name) -> Result<std::filesystem::path> {
    std::replace(name.begin(), name.end(), '\\', '/');
    // Check drive/stream syntax on every platform, including drive-relative C:foo.
    if (name.empty() || name.find('\0') != std::string::npos || name.find(':') != std::string::npos)
        return ErrorCode::InvalidArg;
    auto path = std::filesystem::u8path(name);
    if (path.has_root_path())
        return ErrorCode::InvalidArg;
    for (const auto& part : path) {
        if (part == "..")
            return ErrorCode::InvalidArg;
    }
    return path.lexically_normal();
}

auto samePath(const std::filesystem::path& left, const std::filesystem::path& right) -> bool {
#ifdef _WIN32
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
    return left == right;
#endif
}

auto trimTrailingSeparator(std::filesystem::path path) -> std::filesystem::path {
    path = path.lexically_normal();
    if (!path.has_filename() && path.has_parent_path() && !samePath(path, path.root_path()))
        path = path.parent_path();
    return path;
}

// Existing links inside the destination root must not redirect an otherwise safe
// archive path outside its destination. Ancestors of the caller-chosen root
// (such as macOS /var -> private/var or /tmp -> private/tmp) are outside the
// archive boundary and must not be rejected.
auto checkOutputLinks(std::filesystem::path path, const std::filesystem::path& root) -> VoidResult {
#ifdef _WIN32
    // Do not walk the Win32 device namespace (\\?\) as a filesystem ancestor.
    auto stripDevicePrefix = [](std::filesystem::path value) {
        const auto raw = value.native();
        if (raw.compare(0, 8, L"\\\\?\\UNC\\") == 0)
            return std::filesystem::path(L"\\\\" + raw.substr(8));
        if (raw.compare(0, 4, L"\\\\?\\") == 0)
            return std::filesystem::path(raw.substr(4));
        return value;
    };
    path = stripDevicePrefix(std::move(path));
    const auto boundary = trimTrailingSeparator(stripDevicePrefix(root));
#else
    const auto boundary = trimTrailingSeparator(root);
#endif
    path = trimTrailingSeparator(std::move(path));
    while (!path.empty() && !samePath(path, boundary)) {
        std::error_code error;
        const auto status = std::filesystem::symlink_status(nativePath(path), error);
        if (error && error != std::errc::no_such_file_or_directory)
            return ErrorCode::WriteError;
        if (std::filesystem::is_symlink(status))
            return ErrorCode::InvalidArg;
        auto parent = path.parent_path();
        if (parent == path)
            break;
        path = std::move(parent);
    }
    return {};
}

// Both the reader's stream and the callback retain this guard. Explicitly
// closing before removal also works when a reader retains its stream on error.
struct ActiveOutput {
    lib7z::io::FileOutStream file;
    std::filesystem::path path;
    std::shared_ptr<detail::ProgressState> progress;
    std::function<VoidResult(uint64_t)> advance;
    bool direct = false;
    bool finished = false;
    std::optional<lib7z::FileTime> mTime;
    bool committed = false;
    bool owned = false;

    auto discard() noexcept -> void {
        file.close();
        if (owned && !committed) {
            std::error_code ignored;
            std::filesystem::remove(nativePath(path), ignored);
            owned = false;
        }
    }

    ~ActiveOutput() { discard(); }
};

// One writer owns all file operations after submission. Capacity includes the
// task being executed; recycled buffers keep the allocation footprint bounded.
class DiskWriteQueue {
    struct Task {
        std::shared_ptr<ActiveOutput> output;
        std::vector<lib7z::Byte> data;
        std::optional<lib7z::FileTime> mTime;
        bool finish = false;
    };
    std::mutex _mutex;
    std::condition_variable _ready, _space;
    std::deque<Task> _tasks;
    std::vector<std::vector<lib7z::Byte>> _pool;
    size_t _pending = 0;
    bool _stop = false;
    ErrorCode _error = ErrorCode::Ok;
    std::thread _worker;

    auto run() noexcept -> void {
        for (;;) {
            Task task;
            {
                std::unique_lock<std::mutex> lock(_mutex);
                _ready.wait(lock, [&] { return _stop || !_tasks.empty(); });
                if (_tasks.empty()) return;
                task = std::move(_tasks.front());
                _tasks.pop_front();
            }
            VoidResult result;
            try {
                if (task.finish) {
                    result = task.output->file.flush();
                    if (result && task.mTime) result = task.output->file.setMTime(*task.mTime);
                    task.output->file.close();
                } else {
                    result = task.output->file.writeExact(task.data.data(), task.data.size());
                }
            } catch (const std::bad_alloc&) { result = ErrorCode::OutOfMemory; }
              catch (...) { result = ErrorCode::WriteError; }
            {
                std::lock_guard<std::mutex> lock(_mutex);
                if (!result && _error == ErrorCode::Ok) _error = result.error();
                if (!task.data.empty()) {
                    task.data.clear();
                    // Pre-reserved pool capacity makes this operation non-allocating.
                    _pool.push_back(std::move(task.data));
                }
                --_pending;
            }
            _space.notify_all();
        }
    }
  public:
    DiskWriteQueue() { _pool.reserve(16); _worker = std::thread([this] { run(); }); }
    ~DiskWriteQueue() {
        (void)drain();
        { std::lock_guard<std::mutex> lock(_mutex); _stop = true; }
        _ready.notify_one();
        _worker.join();
    }
    auto submit(std::shared_ptr<ActiveOutput> output, const lib7z::Byte* data, size_t size,
                bool finish = false, std::optional<lib7z::FileTime> mTime = {}) -> VoidResult {
        std::unique_lock<std::mutex> lock(_mutex);
        _space.wait(lock, [&] { return _pending < 16 || _error != ErrorCode::Ok; });
        if (_error != ErrorCode::Ok) return _error;
        Task task;
        task.output = std::move(output);
        task.finish = finish;
        task.mTime = mTime;
        if (size) {
            if (!_pool.empty()) { task.data = std::move(_pool.back()); _pool.pop_back(); }
            task.data.assign(data, data + size);
        }
        _tasks.push_back(std::move(task));
        ++_pending;
        lock.unlock();
        _ready.notify_one();
        return {};
    }
    auto drain() -> VoidResult {
        std::unique_lock<std::mutex> lock(_mutex);
        _space.wait(lock, [&] { return _pending == 0; });
        return _error == ErrorCode::Ok ? VoidResult{} : VoidResult{_error};
    }
};

class ProgressOutput : public lib7z::io::SequentialWriter {
    std::shared_ptr<ActiveOutput> _output;
    std::shared_ptr<DiskWriteQueue> _queue;

  public:
    ProgressOutput(std::shared_ptr<ActiveOutput> output, std::shared_ptr<DiskWriteQueue> queue)
        : _output(std::move(output)), _queue(std::move(queue)) {}

    auto write(const lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        lib7z::SizeT written = 0;
        while (written < size) {
            const auto limit = lib7z::SizeT{512 * 1024};
            const auto chunk = std::min(size - written, limit);
            if (_queue) {
                Z7_TRY(_queue->submit(_output, data + written, chunk));
            } else {
                Z7_TRY(_output->file.writeExact(data + written, chunk));
            }
            written += chunk;
            Z7_TRY(_output->advance ? _output->advance(chunk) : _output->progress->advance(chunk));
        }
        return written;
    }

    auto flush() -> VoidResult override {
        if (_queue) return _queue->drain();
        if (_output->finished) return {};
        Z7_TRY(_output->file.flush());
        if (_output->mTime) Z7_TRY(_output->file.setMTime(*_output->mTime));
        _output->file.close();
        _output->finished = true;
        return {};
    }
};

class DiskExtractCallback : public CountingExtractCallback, public lib7z::archive::IArchiveConcurrentExtractCallback {
    struct PathMetadata {
        std::filesystem::path path;
        std::optional<lib7z::FileTime> mTime;
        std::optional<uint32_t> posixAttrib;
        std::optional<uint32_t> winAttrib;
        bool symbolic = false;
    };
    struct LinkItem {
        lib7z::UInt32 index;
        PathMetadata metadata;
        std::filesystem::path target;
    };
    const Archive& _archive;
    std::filesystem::path _destination;
    std::filesystem::path _root;
    ExtractOptions _options;
    std::optional<lib7z::UInt32> _target;
    std::vector<PathMetadata> _metadata;
    std::optional<PathMetadata> _pendingMetadata;
    std::optional<LinkItem> _pendingLink;
    std::vector<LinkItem> _hardLinks;
    std::vector<LinkItem> _symLinks;
    std::shared_ptr<detail::ProgressState> _progress;
    std::shared_ptr<ActiveOutput> _active;
    std::shared_ptr<DiskWriteQueue> _queue = std::make_shared<DiskWriteQueue>();
    std::unordered_set<std::filesystem::path> _verifiedDirs;
    std::unordered_set<std::filesystem::path> _openedPaths;
    bool _pending = false;
    bool _failed = false;
    struct ConcurrentItem {
        std::shared_ptr<ActiveOutput> output;
        std::optional<PathMetadata> metadata;
        std::string name;
        uint64_t size = 0, bytes = 0;
    };
    std::map<lib7z::UInt32, ConcurrentItem> _concurrent;
    std::mutex _concurrentMutex;

    void selectConcurrentItem(const ConcurrentItem& item) {
        auto& info = _progress->info;
        info.currentItem = item.name;
        info.currentItemBytes = item.bytes;
        info.currentItemTotalBytes = item.size;
        info.phase = ProgressPhase::Writing;
        info.phaseBytesWritten = item.bytes;
        info.phaseBytesExpected = item.size;
    }

  public:
    DiskExtractCallback(const Archive& archive, std::filesystem::path destination, const ExtractOptions& options,
                        std::optional<lib7z::UInt32> target = {})
        : CountingExtractCallback(archive, options.errorPolicy),
          IArchiveConcurrentExtractCallback(this),
          _archive(archive),
          _destination(std::move(destination)),
          _options(options),
          _target(target),
          _progress(std::make_shared<detail::ProgressState>(options.onProgress)) {}

    ~DiskExtractCallback() override {
        (void)_queue->drain();
        if (_active)
            _active->discard();
        for (auto& item : _concurrent)
            if (item.second.output) item.second.output->discard();
    }

    auto initialize(const std::vector<lib7z::UInt32>& selected) -> VoidResult {
        std::error_code error;
        _destination = std::filesystem::absolute(_destination, error).lexically_normal();
        if (error)
            return ErrorCode::InvalidArg;
        _root = _target ? _destination.parent_path() : _destination;
        _progress->info.totalItems = selected.empty() ? _archive.count() : selected.size();
        for (size_t i = 0; i < _progress->info.totalItems; ++i) {
            auto entry = _archive.item(selected.empty() ? i : selected[i]);
            if (!entry)
                return entry.error();
            _progress->info.totalBytesExpected += entry->size;
        }
        return {};
    }

    auto progressError() const -> ErrorCode { return _progress->error(); }

    bool supportsConcurrentExtract(const lib7z::UInt32* indices, lib7z::UInt32 count) const override {
        if (_target || _options.errorPolicy != ErrorPolicy::Abort)
            return false;
        std::vector<std::filesystem::path> paths;
        for (lib7z::UInt32 i = 0; i < count; ++i) {
            auto item = _archive.item(indices[i]);
            if (!item || item->isDir || item->isAltStream || !item->symLink.empty() || !item->hardLink.empty())
                return false;
            auto relative = safeRelativePath(item->name);
            if (!relative) return false;
            auto path = _options.stripPath ? relative->filename() : *relative;
            for (const auto& other : paths) {
                auto left = path.begin(), right = other.begin();
                while (left != path.end() && right != other.end() && samePath(*left, *right)) { ++left; ++right; }
                // A repeated destination or file/parent conflict needs archive order.
                if (left == path.end() || right == other.end()) return false;
            }
            paths.push_back(std::move(path));
        }
        return true;
    }

    auto getConcurrentStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialWriter>* output)
        -> VoidResult override {
        std::lock_guard<std::mutex> lock(_concurrentMutex);
        Z7_TRY(getStream(index, output, 0));
        auto& item = _concurrent[index];
        item.name = _progress->info.currentItem;
        item.size = _progress->info.currentItemTotalBytes;
        item.output = std::move(_active);
        item.metadata = std::move(_pendingMetadata);
        _pendingMetadata.reset();
        _pending = false;
        if (item.output) {
            item.output->direct = true;
            if (_options.preserveTimestamps && item.metadata) item.output->mTime = item.metadata->mTime;
            *output = std::make_unique<ProgressOutput>(item.output, nullptr);
        }
        if (item.output) item.output->advance = [this, index](uint64_t bytes) -> VoidResult {
            std::lock_guard<std::mutex> guard(_concurrentMutex);
            if (_progress->error() != ErrorCode::Ok) return _progress->error();
            _concurrent.at(index).bytes += bytes;
            _progress->info.totalBytesProcessed += bytes;
            _progress->info.totalBytesWritten += bytes;
            // Keep one foreground file while all workers advance the global total.
            selectConcurrentItem(_concurrent.begin()->second);
            return _progress->report(false);
        };
        return {};
    }

    bool onConcurrentProgress(lib7z::UInt32) override {
        std::lock_guard<std::mutex> lock(_concurrentMutex);
        return _progress->report(false).has_value();
    }

    auto finishConcurrentItem(lib7z::UInt32 index, ErrorCode error) -> VoidResult override {
        std::lock_guard<std::mutex> lock(_concurrentMutex);
        auto found = _concurrent.find(index);
        if (found == _concurrent.end()) return ErrorCode::InvalidArg;
        auto& item = found->second;
        beginItem(index);
        _active = std::move(item.output);
        _pendingMetadata = std::move(item.metadata);
        _failed = false;
        _pending = true;
        selectConcurrentItem(item);
        auto result = error == ErrorCode::Ok ? setOperationResult(0) : failItem(error);
        _pending = false;
        _concurrent.erase(found);
        return result;
    }

    auto onProgress(const lib7z::UInt64*, const lib7z::UInt64*) -> bool override {
        return _progress->report(false).has_value();
    }

    auto onExtractProgress(lib7z::archive::ExtractPhase phase, lib7z::UInt64 completed, lib7z::UInt64 expected)
        -> bool override {
        auto& info = _progress->info;
        ProgressPhase next = ProgressPhase::None;
        switch (phase) {
        case lib7z::archive::ExtractPhase::Reading:
            next = ProgressPhase::Reading;
            break;
        case lib7z::archive::ExtractPhase::Decrypting:
            next = ProgressPhase::Decrypting;
            break;
        case lib7z::archive::ExtractPhase::Decoding:
            next = ProgressPhase::Decoding;
            break;
        case lib7z::archive::ExtractPhase::Writing:
            next = ProgressPhase::Writing;
            break;
        }
        const auto previous = info.phase == next && completed >= info.phaseBytesWritten ? info.phaseBytesWritten : 0;
        if (next == ProgressPhase::Reading)
            info.totalBytesRead += completed - previous;
        if (next == ProgressPhase::Decoding)
            info.totalBytesEncoded += completed - previous;
        const bool changed = info.phase != next;
        info.phase = next;
        info.phaseBytesWritten = completed;
        info.phaseBytesExpected = expected;
        return _progress->report(changed || (expected && completed == expected)).has_value();
    }

    auto failItem(ErrorCode error) -> VoidResult {
        auto drained = _queue->drain();
        if (!drained) error = drained.error();
        if (_active)
            _active->discard();
        _active.reset();
        _pendingMetadata.reset();
        _pendingLink.reset();
        _failed = true;
        if (progressError() != ErrorCode::Ok)
            return progressError();
        return CountingExtractCallback::failItem(error);
    }

    auto setOperationResult(lib7z::Int32 result) -> VoidResult override {
        if (progressError() != ErrorCode::Ok)
            return failItem(progressError());
        if (result != 0)
            return failItem(ErrorCode::DataError);
        if (_failed || !_pending)
            return CountingExtractCallback::setOperationResult(result);
        auto& info = _progress->info;
        info.totalBytesProcessed += info.currentItemTotalBytes - info.currentItemBytes;
        info.currentItemBytes = info.currentItemTotalBytes;
        ++info.completedItems;
        auto reported = _progress->report();
        if (!reported) return failItem(reported.error());
        if (_active) {
            const auto stamp = _options.preserveTimestamps && _pendingMetadata ? _pendingMetadata->mTime : std::optional<lib7z::FileTime>{};
            _active->committed = true;
            auto queued = _active->direct
                ? (_active->finished ? VoidResult{} : VoidResult{ErrorCode::WriteError})
                : _queue->submit(_active, nullptr, 0, true, stamp);
            if (!queued) {
                _active->committed = false;
                return failItem(queued.error());
            }
            if (_pendingMetadata) _pendingMetadata->mTime.reset();
        }
        if (_pendingLink) {
            auto& links = _pendingLink->metadata.symbolic ? _symLinks : _hardLinks;
            links.push_back(std::move(*_pendingLink));
        } else {
            if (_pendingMetadata && (_pendingMetadata->mTime || _pendingMetadata->posixAttrib || _pendingMetadata->winAttrib))
                _metadata.push_back(*_pendingMetadata);
            Z7_TRY(CountingExtractCallback::setOperationResult(0));
        }
        _active.reset();
        _pendingMetadata.reset();
        _pendingLink.reset();
        _pending = false;
        return {};
    }

    auto getStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialWriter>* output, lib7z::Int32 mode)
        -> VoidResult override {
        Z7_TRY(CountingExtractCallback::getStream(index, output, mode));
        if (_active) {
            (void)_queue->drain();
            _active->discard();
        }
        _active.reset();
        _pendingMetadata.reset();
        _pendingLink.reset();
        _failed = false;
        _pending = mode == 0 && (!_target || index == *_target);
        if (_pending) {
            auto entry = _archive.item(index);
            if (!entry)
                return entry.error();
            _progress->info.currentItem = entry->name;
            _progress->info.currentItemBytes = 0;
            _progress->info.currentItemTotalBytes = entry->size;
            _progress->info.phase = ProgressPhase::Writing;
            _progress->info.phaseBytesWritten = 0;
            _progress->info.phaseBytesExpected = entry->size;
            Z7_TRY(_progress->report());
        }
        auto created = createStream(index, output, mode);
        if (created)
            return {};
        output->reset();
        return failItem(created.error());
    }

  private:
    static auto samePath(const std::filesystem::path& left, const std::filesystem::path& right) -> bool {
#ifdef _WIN32
        return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
        return left == right;
#endif
    }

    auto withinRoot(const std::filesystem::path& path) const -> bool {
        const auto relative = path.lexically_normal().lexically_relative(_root);
        return !relative.empty() && *relative.begin() != ".." && !relative.has_root_path();
    }

    auto linkTarget(std::string target) const -> Result<std::filesystem::path> {
        std::replace(target.begin(), target.end(), '\\', '/');
        if (target.empty() || target.find('\0') != std::string::npos || target.find(':') != std::string::npos)
            return ErrorCode::InvalidArg;
        auto path = std::filesystem::u8path(target);
        if (path.has_root_path())
            return ErrorCode::InvalidArg;
        return path;
    }

    auto createStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialWriter>* output, lib7z::Int32 mode)
        -> VoidResult {
        output->reset();
        if (mode != 0 || (_target && index != *_target))
            return {};
        auto itemResult = _archive.item(index);
        if (!itemResult)
            return itemResult.error();
        const auto& item = *itemResult;
        const bool symbolic = !item.symLink.empty();
        const bool link = symbolic || !item.hardLink.empty();
        if (link && !_options.preserveLinks)
            return {};
        if (link && (item.isAltStream || (symbolic && !item.hardLink.empty())))
            return ErrorCode::InvalidArg;
        std::string name = item.name, stream;
        if (item.isAltStream) {
            if (!_options.preserveAlternateStreams || item.isDir)
                return ErrorCode::InvalidArg;
            const auto colon = name.rfind(':');
            if (colon == std::string::npos)
                return ErrorCode::InvalidArg;
            stream = name.substr(colon + 1);
            auto streamPath = safeRelativePath(stream);
            if (!streamPath || streamPath->has_parent_path() || stream == "." || stream == "..")
                return ErrorCode::InvalidArg;
            name.resize(colon);
        }
        auto relative = safeRelativePath(name);
        if (!relative)
            return relative.error();
        if (_options.stripPath && item.isDir)
            return {};
        if (_options.stripPath)
            *relative = relative->filename();
        if (!item.isDir && (relative->empty() || relative->filename().empty() || *relative == "."))
            return ErrorCode::InvalidArg;
        auto path = _target ? _destination : _destination / *relative;
        std::filesystem::path target;
        if (link) {
            auto parsed = linkTarget(symbolic ? item.symLink : item.hardLink);
            if (!parsed)
                return parsed.error();
            target = *parsed;
            const auto resolved = (symbolic ? path.parent_path() / target : _root / target);
            if (!withinRoot(resolved))
                return ErrorCode::InvalidArg;
            Z7_TRY(checkOutputLinks(resolved, _root));
        }
        if (!stream.empty()) {
            Z7_TRY(checkOutputLinks(path, _root));
            path += std::filesystem::u8path(":" + stream);
        }
        std::error_code error;
        if (!item.isDir) {
            const bool exists = std::filesystem::exists(nativePath(path), error);
            if (error)
                return ErrorCode::WriteError;
            if (exists || !stream.empty()) Z7_TRY(_queue->drain());
            if (exists && _options.overwritePolicy == OverwritePolicy::Skip)
                return {};
            if (exists && (_options.overwritePolicy == OverwritePolicy::RenameOutput ||
                           _options.overwritePolicy == OverwritePolicy::RenameExisting)) {
                const auto original = path;
                for (lib7z::UInt64 suffix = 1;; ++suffix) {
                    path = original.parent_path() /
                           std::filesystem::u8path(original.stem().u8string() + "_" + std::to_string(suffix) +
                                                   original.extension().u8string());
                    const bool occupied = std::filesystem::exists(nativePath(path), error);
                    if (error)
                        return ErrorCode::WriteError;
                    if (!occupied)
                        break;
                }
                if (_options.overwritePolicy == OverwritePolicy::RenameExisting) {
                    Z7_TRY(checkOutputLinks(original, _root));
                    std::filesystem::rename(nativePath(original), nativePath(path), error);
                    if (error)
                        return ErrorCode::WriteError;
                    path = original;
                }
            }
        }
        const auto directory = (item.isDir ? path : path.parent_path()).lexically_normal();
        if (!link && !item.isDir && _verifiedDirs.count(directory)) {
            const auto status = std::filesystem::symlink_status(nativePath(path), error);
            if (std::filesystem::is_symlink(status)) return ErrorCode::InvalidArg;
            if (error && error != std::errc::no_such_file_or_directory) return ErrorCode::WriteError;
            error.clear();
        } else {
            Z7_TRY(checkOutputLinks(path, _root));
            if (!directory.empty()) std::filesystem::create_directories(nativePath(directory), error);
            if (error) return ErrorCode::WriteError;
            if (!link) _verifiedDirs.insert(directory);
        }
        if (link) {
            // Recheck relative symlink targets after RenameOutput changes the link's name.
            if (symbolic && !withinRoot(path.parent_path() / target))
                return ErrorCode::InvalidArg;
            _pendingLink = LinkItem{index,
                                    {path, item.mTime, item.posixAttrib, item.attrib, symbolic},
                                    symbolic ? target : (_root / target).lexically_normal()};
            return {};
        }
        if (!item.isDir) {
            if (!_openedPaths.insert(path.lexically_normal()).second) Z7_TRY(_queue->drain());
            _active = std::make_shared<ActiveOutput>();
            _active->path = path;
            _active->progress = _progress;
            Z7_TRY(_active->file.createAlways(path.u8string().c_str()));
            _active->owned = true;
            if (item.size >= (1u << 20))
                (void)_active->file.preallocate(item.size);
            *output = std::make_unique<ProgressOutput>(_active, _queue);
        }
        _pendingMetadata = PathMetadata{path, item.mTime, item.posixAttrib, item.attrib};
        return {};
    }

    auto validateSymbolicTarget(const LinkItem& link) const -> VoidResult {
        // Expand queued links before creating any of them. In particular, do not
        // simplify "link/.." before resolving link: it may change the parent.
        auto current = link.metadata.path.parent_path();
        std::deque<std::filesystem::path> parts(link.target.begin(), link.target.end());
        size_t followed = 0;
        while (!parts.empty()) {
            const auto part = parts.front();
            parts.pop_front();
            if (part.empty() || part == ".")
                continue;
            if (part == "..") {
                if (samePath(current, _root))
                    return ErrorCode::InvalidArg;
                current = current.parent_path();
                continue;
            }
            current /= part;
            Z7_TRY(checkOutputLinks(current, _root));
            const auto queued = std::find_if(_symLinks.rbegin(), _symLinks.rend(), [&](const auto& item) {
                return samePath(item.metadata.path.lexically_normal(), current);
            });
            if (queued != _symLinks.rend()) {
                if (++followed > 40)
                    return ErrorCode::InvalidArg;
                current = current.parent_path();
                parts.insert(parts.begin(), queued->target.begin(), queued->target.end());
            }
        }
        return withinRoot(current) ? VoidResult{} : VoidResult{ErrorCode::InvalidArg};
    }

    auto restoreLink(const LinkItem& link) -> VoidResult {
        Z7_TRY(checkOutputLinks(link.metadata.path, _root));
        if (!link.metadata.symbolic && samePath(link.metadata.path.lexically_normal(), link.target))
            return ErrorCode::InvalidArg;
        std::error_code error;
        if (std::filesystem::exists(nativePath(link.metadata.path), error)) {
            if (_options.overwritePolicy == OverwritePolicy::Skip)
                return CountingExtractCallback::setOperationResult(0);
            if (!std::filesystem::is_regular_file(nativePath(link.metadata.path), error))
                return ErrorCode::WriteError;
            // Remove the directory entry, never truncate an existing hard-linked inode.
            std::filesystem::remove(nativePath(link.metadata.path), error);
        }
        if (error)
            return ErrorCode::WriteError;
        if (link.metadata.symbolic) {
            std::filesystem::create_symlink(link.target, nativePath(link.metadata.path), error);
#ifdef _WIN32
            // The error_code overload contains filesystem errors, including a
            // missing symlink privilege. Record those failures without aborting.
            if (error.value() == ERROR_PRIVILEGE_NOT_HELD || error == std::errc::permission_denied) {
                (void)CountingExtractCallback::failItem(ErrorCode::WriteError);
                return {};
            }
#endif
        } else {
            Z7_TRY(checkOutputLinks(link.target, _root));
            std::filesystem::create_hard_link(nativePath(link.target), nativePath(link.metadata.path), error);
        }
        if (error)
            return ErrorCode::WriteError;
        _metadata.push_back(link.metadata);
        return CountingExtractCallback::setOperationResult(0);
    }

    auto restoreTimestamp(const PathMetadata& item) -> VoidResult {
        if (!_options.preserveTimestamps || !item.mTime)
            return {};
        const auto ticks = lib7z::time::toNtfs(*item.mTime);
        if (!ticks)
            return {};
#ifdef _WIN32
        const FILETIME stamp{static_cast<DWORD>(*ticks), static_cast<DWORD>(*ticks >> 32)};
        const HANDLE file = CreateFileW(nativePath(item.path).c_str(), FILE_WRITE_ATTRIBUTES,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            return ErrorCode::WriteError;
        const BOOL success = SetFileTime(file, nullptr, nullptr, &stamp);
        CloseHandle(file);
        if (!success)
            return ErrorCode::WriteError;
#else
        const auto seconds =
            static_cast<lib7z::Int64>(*ticks / lib7z::time::kTicksPerSecond) - lib7z::time::kUnixEpochSeconds;
        const timespec times[2]{
            {0, UTIME_OMIT},
            {static_cast<time_t>(seconds), static_cast<long>((*ticks % lib7z::time::kTicksPerSecond) * 100)}};
        if (::utimensat(AT_FDCWD, item.path.c_str(), times, AT_SYMLINK_NOFOLLOW) != 0)
            return ErrorCode::WriteError;
#endif
        return {};
    }

    auto restorePermissions(const PathMetadata& item) -> VoidResult {
        // chmod follows symlinks; their mode must never change the target's mode.
        if (!_options.preservePosixAttributes || item.symbolic)
            return {};
#ifdef _WIN32
        const bool readOnly = (item.posixAttrib && (*item.posixAttrib & 0222) == 0) ||
                              (item.winAttrib && (*item.winAttrib & FILE_ATTRIBUTE_READONLY));
        if (readOnly) {
            const DWORD attributes = GetFileAttributesW(nativePath(item.path).c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES ||
                !SetFileAttributesW(nativePath(item.path).c_str(), attributes | FILE_ATTRIBUTE_READONLY))
                return ErrorCode::WriteError;
        }
#else
        if (item.posixAttrib && ::chmod(item.path.c_str(), static_cast<mode_t>(*item.posixAttrib & 07777)) != 0)
            return ErrorCode::WriteError;
#endif
        return {};
    }

  public:
    auto finalize() -> VoidResult {
        Z7_TRY(_queue->drain());
        // Hard links may themselves precede their hard-link targets in the archive.
        while (!_hardLinks.empty()) {
            bool advanced = false;
            for (auto it = _hardLinks.begin(); it != _hardLinks.end();) {
                std::error_code error;
                if (!std::filesystem::exists(nativePath(it->target), error) && !error) {
                    ++it;
                    continue;
                }
                beginItem(it->index);
                auto restored = restoreLink(*it);
                if (!restored)
                    Z7_TRY(CountingExtractCallback::failItem(restored.error()));
                it = _hardLinks.erase(it);
                advanced = true;
            }
            if (!advanced) {
                for (const auto& link : _hardLinks) {
                    beginItem(link.index);
                    Z7_TRY(CountingExtractCallback::failItem(ErrorCode::WriteError));
                }
                break;
            }
        }
        std::vector<bool> valid(_symLinks.size(), true);
        for (size_t i = 0; i < _symLinks.size(); ++i) {
            auto checked = validateSymbolicTarget(_symLinks[i]);
            if (!checked) {
                valid[i] = false;
                beginItem(_symLinks[i].index);
                Z7_TRY(CountingExtractCallback::failItem(checked.error()));
            }
        }
        for (size_t i = 0; i < _symLinks.size(); ++i) {
            if (!valid[i])
                continue;
            beginItem(_symLinks[i].index);
            auto restored = restoreLink(_symLinks[i]);
            if (!restored)
                Z7_TRY(CountingExtractCallback::failItem(restored.error()));
        }
        std::stable_sort(_metadata.begin(), _metadata.end(), [](const auto& left, const auto& right) {
            return std::distance(left.path.begin(), left.path.end()) >
                   std::distance(right.path.begin(), right.path.end());
        });
        for (const auto& item : _metadata) {
            Z7_TRY(restoreTimestamp(item));
            Z7_TRY(restorePermissions(item));
        }
        return {};
    }
};

class ArchiveImpl : public Archive {
    std::string _formatName;
    uint64_t _detectedOffset = 0;
    std::vector<std::filesystem::path> _volumePaths;
    std::unique_ptr<lib7z::archive::ArchiveReader> _reader;
    std::string _password;
    std::string _encoding;
    std::vector<std::string> _decodedNames;

    auto checkPassword(size_t index) const -> VoidResult {
        if (isHeaderEncrypted())
            return _password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
        if (index >= count())
            return ErrorCode::InvalidArg;
        auto entry = _reader->item(static_cast<lib7z::UInt32>(index));
        if (!entry)
            return entry.error();
        if (entry->encrypted && _password.empty())
            return ErrorCode::PasswordRequired;
        return {};
    }

    auto readerIndices(const std::vector<size_t>& indices) const -> Result<std::vector<lib7z::UInt32>> {
        std::vector<lib7z::UInt32> result;
        result.reserve(indices.size());
        for (const auto index : indices) {
            if (index >= count())
                return ErrorCode::InvalidArg;
            result.push_back(static_cast<lib7z::UInt32>(index));
        }
        // Readers require sorted indices; each selected item is processed once.
        std::sort(result.begin(), result.end());
        result.erase(std::unique(result.begin(), result.end()), result.end());
        return result;
    }

    auto topology() const -> std::pair<size_t, std::string> {
        if (isHeaderEncrypted())
            return {};
        std::unordered_set<std::string> roots;
        bool rootFile = false;
        for (size_t index = 0; index < count(); ++index) {
            auto entry = item(index);
            if (!entry)
                continue;
            auto name = std::move(entry->name);
            std::replace(name.begin(), name.end(), '\\', '/');
            const auto first = name.find_first_not_of('/');
            if (first == std::string::npos)
                continue;
            name = name.substr(first, name.find_last_not_of('/') - first + 1);
            const auto slash = name.find('/');
            roots.insert(name.substr(0, slash));
            if (slash == std::string::npos && !entry->isDir)
                rootFile = true;
        }
        return {roots.size(), roots.size() == 1 && !rootFile ? *roots.begin() : std::string{}};
    }

    auto extractEntries(const std::vector<lib7z::UInt32>& selected, DiskExtractCallback& callback, ErrorPolicy policy)
        -> VoidResult {
        if (policy == ErrorPolicy::Abort) {
            auto status = _reader->extract(selected.empty() ? nullptr : selected.data(),
                                           selected.empty() ? std::numeric_limits<lib7z::UInt32>::max()
                                                            : static_cast<lib7z::UInt32>(selected.size()),
                                           0, &callback);
            if (callback.progressError() != ErrorCode::Ok)
                return callback.progressError();
            return status;
        }
        // Some readers return item errors directly rather than reporting through
        // setOperationResult. Dispatch each selected item so those errors cannot
        // prevent later items from running. Reader caches survive these calls.
        const auto total = selected.empty() ? count() : selected.size();
        for (size_t position = 0; position < total; ++position) {
            const auto index = selected.empty() ? static_cast<lib7z::UInt32>(position) : selected[position];
            callback.beginItem(index);
            auto status = checkPassword(index);
            if (status)
                status = _reader->extract(&index, 1, 0, &callback);
            if (callback.progressError() != ErrorCode::Ok)
                return callback.progressError();
            if (!status) {
                const auto error = status.error();
                if (error == ErrorCode::ProgressAbort || error == ErrorCode::OutOfMemory ||
                    error == ErrorCode::ReadError)
                    return error;
                Z7_TRY(callback.failItem(error));
            }
        }
        return {};
    }

  public:
    ArchiveImpl(std::string formatName, std::unique_ptr<lib7z::archive::ArchiveReader> reader, std::string password,
                std::vector<std::filesystem::path> volumePaths = {}, uint64_t detectedOffset = 0)
        : _formatName(std::move(formatName)),
          _detectedOffset(detectedOffset),
          _volumePaths(std::move(volumePaths)),
          _reader(std::move(reader)),
          _password(std::move(password)) {}

    ~ArchiveImpl() override {
        if (_reader) {
            _reader->close();
        }
    }

    auto detectedOffset() const -> uint64_t override { return _detectedOffset; }

    auto formatName() const -> std::string override { return _formatName; }

    auto rawReader() -> lib7z::archive::ArchiveReader* override { return _reader.get(); }

    auto encoding() const -> std::string override { return _encoding; }

    auto setEncoding(const std::string& encodingName) -> VoidResult override {
        if (isHeaderEncrypted())
            return ErrorCode::PasswordRequired;
        std::string pendingEncoding = encodingName;
        std::vector<std::string> names;
        if (!encodingName.empty()) {
            // Validate even empty archives and archives with only Unicode names.
            Z7_TRY(lib7z::text::convertToUtf8({}, encodingName));
            names.reserve(count());
            for (lib7z::UInt32 i = 0; i < _reader->numItems(); ++i) {
                auto entry = _reader->item(i);
                if (!entry)
                    return entry.error();
                if (!entry->nameIsUnicode && !entry->rawName.empty()) {
                    auto decoded = lib7z::text::convertToUtf8(entry->rawName, encodingName);
                    if (!decoded)
                        return decoded.error();
                    names.push_back(std::move(*decoded));
                } else {
                    names.push_back(std::move(entry->name));
                }
            }
        }
        _decodedNames.swap(names);
        _encoding.swap(pendingEncoding);
        return {};
    }

    auto isHeaderEncrypted() const -> bool override { return _reader->isHeaderEncrypted(); }

    auto unlock(const std::string& password) -> VoidResult override {
        _password = password;
        Z7_TRY(_reader->unlock(password));
        return setEncoding(_encoding);
    }

    auto count() const -> size_t override { return _reader ? static_cast<size_t>(_reader->numItems()) : 0; }

    auto volumeCount() const -> size_t override { return _volumePaths.empty() ? 1 : _volumePaths.size(); }
    auto volumePaths() const -> std::vector<std::filesystem::path> override { return _volumePaths; }

    auto rootItemCount() const -> size_t override { return topology().first; }
    auto hasSingleRootFolder() const -> bool override { return !topology().second.empty(); }
    auto rootFolderName() const -> std::string override { return topology().second; }

    auto item(size_t index) const -> Result<ArchiveItem> override {
        if (!_reader)
            return ErrorCode::Fail;
        if (index >= _reader->numItems())
            return ErrorCode::InvalidArg;
        auto entry = _reader->item(static_cast<lib7z::UInt32>(index));
        if (entry && index < _decodedNames.size())
            entry->name = _decodedNames[index];
        return entry;
    }

    auto items() const -> std::vector<ArchiveItem> override {
        std::vector<ArchiveItem> list;
        if (!_reader)
            return list;
        const auto n = _reader->numItems();
        list.reserve(n);
        for (lib7z::UInt32 i = 0; i < n; ++i) {
            auto it = item(i);
            if (it) {
                list.push_back(std::move(it.value()));
            }
        }
        return list;
    }

    auto extractToMemory(size_t index, std::vector<uint8_t>& outBuffer, uint64_t maxBytes) -> VoidResult override {
        try {
            Z7_TRY(checkPassword(index));
            auto entry = item(index);
            if (!entry)
                return entry.error();
            maxBytes = std::min(maxBytes, kMaxMemoryExtractSize);
            if (entry->size > maxBytes)
                return ErrorCode::OutOfMemory;
            const auto target = static_cast<lib7z::UInt32>(index);
            MemoryExtractCallback callback(target, entry->size ? entry->size : maxBytes);
            auto result = _reader->extract(&target, 1, 0, &callback);
            if (callback.limitExceeded()) return ErrorCode::OutOfMemory;
            Z7_TRY(result);
            outBuffer = callback.takeBuffer();
            return {};
        } catch (const std::bad_alloc&) { return ErrorCode::OutOfMemory; } catch (const std::length_error&) {
            return ErrorCode::OutOfMemory;
        }
    }

    auto extract(const std::vector<size_t>& indices, const std::filesystem::path& destDir,
                 const ExtractOptions& options) -> Result<ExtractResult> override {
        if (isHeaderEncrypted())
            return _password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
        auto selected = readerIndices(indices);
        if (!selected)
            return selected.error();
        if (options.errorPolicy == ErrorPolicy::Abort) {
            if (selected->empty()) {
                for (size_t i = 0; i < count(); ++i)
                    Z7_TRY(checkPassword(i));
            } else {
                for (const auto i : *selected)
                    Z7_TRY(checkPassword(i));
            }
        }
        if (destDir.empty())
            return ErrorCode::InvalidArg;
        std::error_code error;
        std::filesystem::create_directories(nativePath(destDir), error);
        if (error)
            return ErrorCode::WriteError;
        DiskExtractCallback callback(*this, destDir, options);
        Z7_TRY(callback.initialize(*selected));
        Z7_TRY(extractEntries(*selected, callback, options.errorPolicy));
        Z7_TRY(callback.finalize());
        return callback.result();
    }

    auto test(const std::vector<size_t>& indices) -> Result<ExtractResult> override {
        if (isHeaderEncrypted())
            return _password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
        auto selected = readerIndices(indices);
        if (!selected)
            return selected.error();
        const auto total = selected->empty() ? count() : selected->size();
        for (size_t position = 0; position < total; ++position) {
            const auto index = selected->empty() ? static_cast<lib7z::UInt32>(position) : (*selected)[position];
            Z7_TRY(checkPassword(index));
        }
        class TestExtractCallback : public lib7z::archive::IArchiveExtractCallback {
            ExtractResult _result;

          public:
            auto getStream(lib7z::UInt32, std::unique_ptr<lib7z::io::SequentialWriter>* output, lib7z::Int32)
                -> VoidResult override {
                output->reset();
                return {};
            }
            auto setOperationResult(lib7z::Int32 result) -> VoidResult override {
                if (result != 0) {
                    ++_result.errCount;
                    return ErrorCode::DataError;
                }
                ++_result.okCount;
                return {};
            }
            auto result() const -> const ExtractResult& { return _result; }
        } callback;

        if (total > 0) {
            Z7_TRY(_reader->extract(selected->empty() ? nullptr : selected->data(),
                                    selected->empty() ? std::numeric_limits<lib7z::UInt32>::max()
                                                      : static_cast<lib7z::UInt32>(selected->size()),
                                    1, &callback));
        }
        return callback.result();
    }

    auto extractAll(const std::filesystem::path& destDir, const ExtractOptions& options) -> VoidResult override {
        auto result = extract({}, destDir, options);
        if (!result)
            return result.error();
        return result->errCount && options.errorPolicy == ErrorPolicy::Abort ? VoidResult{ErrorCode::DataError}
                                                                             : VoidResult{};
    }

    auto extractItem(size_t index, const std::filesystem::path& destPath, const ExtractOptions& options)
        -> VoidResult override {
        if (isHeaderEncrypted())
            return _password.empty() ? ErrorCode::PasswordRequired : ErrorCode::WrongPassword;
        if (options.errorPolicy == ErrorPolicy::Abort)
            Z7_TRY(checkPassword(index));
        if (index >= count() || destPath.empty())
            return ErrorCode::InvalidArg;
        const auto target = static_cast<lib7z::UInt32>(index);
        DiskExtractCallback callback(*this, destPath, options, target);
        Z7_TRY(callback.initialize({target}));
        Z7_TRY(extractEntries({target}, callback, options.errorPolicy));
        if (callback.errCount() && options.errorPolicy == ErrorPolicy::Abort)
            return ErrorCode::DataError;
        return callback.finalize();
    }
};

auto openFile(const std::filesystem::path& path, const std::string& password, const std::string& formatHint,
              bool allowLocked) -> Result<std::unique_ptr<Archive>> {
    std::error_code ec;
    if (!std::filesystem::exists(nativePath(path), ec) || !std::filesystem::is_regular_file(nativePath(path), ec)) {
        return ErrorCode::FileNotFound;
    }

    auto resolved = lib7z::archive::SmartVolumeResolver::resolve(nativePath(path), password);
    if (resolved.status != ErrorCode::Ok)
        return resolved.status;
    auto input = openInput(resolved);
    if (!input) return input.error();
    std::string hintExt = resolved.volumes.front().extension().u8string();
    std::transform(hintExt.begin(), hintExt.end(), hintExt.begin(),
                   [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
    auto& registry = lib7z::core::ArchiveRegistry::instance();
    auto candidates = lib7z::core::FormatDetector::detectCandidates(input->get(), hintExt);
    if (!formatHint.empty()) {
        std::string format;
        for (size_t i = 0; i < registry.formatCount(); ++i) {
            auto name = registry.formatInfo(i).name;
            auto hint = formatHint;
            std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            std::transform(hint.begin(), hint.end(), hint.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (name == hint) format = registry.formatInfo(i).name;
        }
        if (format.empty()) return ErrorCode::Unsupported;
        uint64_t offset = 0;
        if (!candidates.empty() && candidates.front().format == format) offset = candidates.front().baseOffset;
        candidates = {{format, offset}};
    }
    if (candidates.empty()) return ErrorCode::NoArchive;
    std::string defaultName = path.stem().u8string();
    if (hintExt == ".tgz" || hintExt == ".txz" || hintExt == ".tbz2" || hintExt == ".tbz") defaultName += ".tar";
    ErrorCode firstError = ErrorCode::NoArchive;
    for (size_t i = 0; i < candidates.size(); ++i) {
        const auto& detected = candidates[i];
        auto reader = registry.createReader(detected.format);
        if (!reader) return ErrorCode::Unsupported;
        std::vector<std::string> names{"defaultName"};
        std::vector<lib7z::PropertyValue> values{defaultName};
        if (!password.empty()) { names.push_back("password"); values.emplace_back(password); }
        Z7_TRY(reader->setProperties(names.data(), values.data(), static_cast<lib7z::UInt32>(names.size())));
        if (i) { input = openInput(resolved); if (!input) return input.error(); }
        auto stream = std::move(*input);
        if (detected.baseOffset)
            stream = std::make_unique<lib7z::io::OffsetSubStream>(std::move(stream), detected.baseOffset);
        auto result = reader->open(std::move(stream));
        if (result || (allowLocked && result.error() == ErrorCode::PasswordRequired && reader->isHeaderEncrypted()))
            return std::unique_ptr<Archive>(std::make_unique<ArchiveImpl>(detected.format, std::move(reader), password,
                std::move(resolved.volumes), detected.baseOffset + resolved.firstVolumeOffset));
        if (!i) firstError = result.error();
        if (result.error() != ErrorCode::NoArchive && result.error() != ErrorCode::DataError && result.error() != ErrorCode::UnexpectedEnd)
            return result.error();
    }
    return firstError;
}

auto openBuffer(const uint8_t* data, size_t size, const std::string& password, bool allowLocked)
    -> Result<std::unique_ptr<Archive>> {
    if (!data || size == 0) {
        return ErrorCode::InvalidArg;
    }

    lib7z::io::MemoryReader probe(data, size);
    const auto candidates = lib7z::core::FormatDetector::detectCandidates(&probe);
    ErrorCode firstError = ErrorCode::NoArchive;
    for (size_t i = 0; i < candidates.size(); ++i) {
        const auto& detected = candidates[i];
        auto reader = lib7z::core::ArchiveRegistry::instance().createReader(detected.format);
        if (!reader) return ErrorCode::Unsupported;
        if (!password.empty()) {
            std::string names[] = {"password"};
            lib7z::PropertyValue values[] = {password};
            Z7_TRY(reader->setProperties(names, values, 1));
        }
        std::unique_ptr<lib7z::io::RandomAccessReader> stream = std::make_unique<lib7z::io::MemoryReader>(data, size);
        if (detected.baseOffset)
            stream = std::make_unique<lib7z::io::OffsetSubStream>(std::move(stream), detected.baseOffset);
        auto result = reader->open(std::move(stream));
        if (result || (allowLocked && result.error() == ErrorCode::PasswordRequired && reader->isHeaderEncrypted()))
            return std::unique_ptr<Archive>(std::make_unique<ArchiveImpl>(detected.format, std::move(reader), password,
                std::vector<std::filesystem::path>{}, detected.baseOffset));
        if (!i) firstError = result.error();
        if (result.error() != ErrorCode::NoArchive && result.error() != ErrorCode::DataError && result.error() != ErrorCode::UnexpectedEnd)
            return result.error();
    }
    return firstError;
}

} // namespace

auto Archive::open(const std::filesystem::path& path, const std::string& password, const std::string& formatHint)
    -> Result<std::unique_ptr<Archive>> {
    return openFile(path, password, formatHint, false);
}

auto Archive::openMemory(const uint8_t* data, size_t size, const std::string& password)
    -> Result<std::unique_ptr<Archive>> {
    return openBuffer(data, size, password, false);
}

auto Archive::openLocked(const std::filesystem::path& path, const std::string& formatHint)
    -> Result<std::unique_ptr<Archive>> {
    return openFile(path, "", formatHint, true);
}

auto Archive::openMemoryLocked(const uint8_t* data, size_t size) -> Result<std::unique_ptr<Archive>> {
    return openBuffer(data, size, "", true);
}

} // namespace mlib7z
