#pragma once

#include "lib7z/archive/ConcurrentExtract.h"

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <new>
#include <thread>

namespace lib7z::archive {
class LockedExtractReader : public io::RandomAccessReader {
    io::RandomAccessReader& _reader;
    std::mutex& _mutex;

  public:
    LockedExtractReader(io::RandomAccessReader& reader, std::mutex& mutex) : _reader(reader), _mutex(mutex) {}
    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
        std::lock_guard<std::mutex> lock(_mutex);
        return _reader.read(buffer, size);
    }
    auto seek(Int64 offset, io::SeekOrigin origin) -> Result<UInt64> override {
        std::lock_guard<std::mutex> lock(_mutex);
        return _reader.seek(offset, origin);
    }
    auto size() -> Result<UInt64> override {
        std::lock_guard<std::mutex> lock(_mutex);
        return _reader.size();
    }
    auto readAt(UInt64 position, Byte* buffer, SizeT size) -> Result<SizeT> override {
        std::lock_guard<std::mutex> lock(_mutex);
        return _reader.readAt(position, buffer, size);
    }
};
// Owns a private stream. Positional reads retain a logical cursor while the
// physical cursor advances, so adjacent readAt calls need no OS seek.
class WorkerExtractReader : public io::RandomAccessReader {
    std::unique_ptr<io::RandomAccessReader> _reader;
    UInt64 _logical = 0;
    std::optional<UInt64> _physical;
  public:
    explicit WorkerExtractReader(std::unique_ptr<io::RandomAccessReader> reader) : _reader(std::move(reader)) {}
    auto size() -> Result<UInt64> override { return _reader->size(); }
    auto readAt(UInt64 position, Byte* buffer, SizeT size) -> Result<SizeT> override {
        if (!_physical || *_physical != position) {
            auto result = _reader->seek((Int64)position, io::SeekOrigin::Set);
            if (!result) { _physical.reset(); return result.error(); }
            _physical = result.value();
        }
        auto result = _reader->read(buffer, size);
        if (result) *_physical += result.value(); else _physical.reset();
        return result;
    }
    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
        auto result = readAt(_logical, buffer, size);
        if (result) _logical += result.value();
        return result;
    }
    auto seek(Int64 offset, io::SeekOrigin origin) -> Result<UInt64> override {
        if (origin == io::SeekOrigin::Cur) {
            auto positioned = _reader->seek((Int64)_logical, io::SeekOrigin::Set);
            if (!positioned) { _physical.reset(); return positioned.error(); }
        }
        auto result = _reader->seek(offset, origin);
        if (!result) { _physical.reset(); return result.error(); }
        _logical = _physical.emplace(result.value());
        return _logical;
    }
};
inline auto independentExtractReader(const io::RandomAccessReader& reader) -> std::unique_ptr<io::RandomAccessReader> {
    auto copy = io::cloneReader(reader);
    return copy ? std::make_unique<WorkerExtractReader>(std::move(copy)) : nullptr;
}
// Batches contain at most eight independent entries. No packed or unpacked
// whole-file buffers: workers write directly to their own bounded output.
template <class Decode>
auto extractParallelBatch(const std::vector<UInt32>& indices, Int32 testMode, IArchiveExtractCallback* callback,
                          Decode decode) -> VoidResult {
    auto* concurrent = IArchiveConcurrentExtractCallback::find(callback);
    if (!testMode && (!concurrent || !concurrent->supportsConcurrentExtract(indices.data(), (UInt32)indices.size())))
        return ErrorCode::NotImplemented;
    struct Job {
        std::unique_ptr<io::SequentialWriter> output;
        ErrorCode error = ErrorCode::Ok;
        UInt64 input = 0, outputBytes = 0;
    };
    std::vector<Job> jobs(indices.size());
    // Open in archive order, before starting any worker. Path checks, overwrite
    // policy and file-start cancellation therefore happen before data writes.
    if (!testMode)
        for (SizeT j = 0; j < jobs.size(); ++j)
            Z7_TRY(concurrent->getConcurrentStream(indices[j], &jobs[j].output));
    std::atomic<bool> stop{false};
    std::mutex callbackMutex;
    class Progress : public codec::IProgress {
        std::function<bool(const UInt64*, const UInt64*)> _report;

      public:
        explicit Progress(std::function<bool(const UInt64*, const UInt64*)> report) : _report(std::move(report)) {}
        bool onProgress(const UInt64* input, const UInt64* output) override { return _report(input, output); }
    };
    std::vector<std::thread> workers;
    workers.reserve(jobs.size());
    // Also joins on allocation / thread creation failure.
    struct Join {
        std::vector<std::thread>& workers;
        ~Join() {
            for (auto& worker : workers)
                if (worker.joinable())
                    worker.join();
        }
    } join{workers};
    try {
        for (SizeT j = 0; j < jobs.size(); ++j)
            workers.emplace_back([&, j] {
                try {
                    Progress progress([&, j](const UInt64* input, const UInt64* output) {
                        if (stop.load(std::memory_order_relaxed))
                            return false;
                        std::lock_guard<std::mutex> lock(callbackMutex);
                        if (stop.load(std::memory_order_relaxed))
                            return false;
                        bool proceed = true;
                        if (!testMode) {
                            proceed = concurrent->onConcurrentProgress(indices[j]);
                        } else if (callback) {
                            if (input)
                                jobs[j].input = std::max(jobs[j].input, *input);
                            if (output)
                                jobs[j].outputBytes = std::max(jobs[j].outputBytes, *output);
                            UInt64 totalIn = 0, totalOut = 0;
                            for (const auto& job : jobs) {
                                totalIn += job.input;
                                totalOut += job.outputBytes;
                            }
                            proceed = callback->onProgress(&totalIn, &totalOut);
                        }
                        if (!proceed)
                            stop.store(true, std::memory_order_relaxed);
                        return proceed;
                    });
                    auto result = decode(indices[j], jobs[j].output.get(), &progress);
                    if (result && jobs[j].output) result = jobs[j].output->flush();
                    if (!result)
                        jobs[j].error = result.error();
                } catch (const std::bad_alloc&) { jobs[j].error = ErrorCode::OutOfMemory; } catch (...) {
                    jobs[j].error = ErrorCode::Fail;
                }
                if (jobs[j].error != ErrorCode::Ok)
                    stop.store(true, std::memory_order_relaxed);
            });
    } catch (...) {
        stop.store(true, std::memory_order_relaxed);
        throw;
    }
    for (auto& worker : workers)
        worker.join();
    ErrorCode error = ErrorCode::Ok;
    // Preserve the actual failure when sibling workers only observed cancellation.
    for (const auto& job : jobs)
        if (job.error != ErrorCode::Ok && (error == ErrorCode::Ok || error == ErrorCode::ProgressAbort))
            error = job.error;
    for (SizeT j = 0; j < jobs.size(); ++j) {
        jobs[j].output.reset();
        if (!testMode) {
            auto result = concurrent->finishConcurrentItem(indices[j], jobs[j].error);
            if (!result && error == ErrorCode::Ok)
                error = result.error();
        } else if (callback && jobs[j].error == ErrorCode::Ok) {
            auto result = callback->setOperationResult(0);
            if (!result && error == ErrorCode::Ok)
                error = result.error();
        }
    }
    return error == ErrorCode::Ok ? VoidResult{} : VoidResult{error};
}
} // namespace lib7z::archive
