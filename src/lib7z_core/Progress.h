#pragma once

#include "lib7z/mlib7z.hpp"

#include <chrono>
#include <new>

namespace mlib7z::detail {

// Codec adapters may translate stream failures; retain the original callback
// error so cancellation and callback exceptions survive those translations.
class ProgressState {
    ProgressCallback _callback;
    ErrorCode _error = ErrorCode::Ok;
    std::chrono::steady_clock::time_point _lastReport{};
    ProgressPhase _lastPhase = ProgressPhase::None;
    std::string _lastItem;
    uint64_t _lastBytes = 0, _lastItemBytes = 0, _lastPhaseBytes = 0;

  public:
    ProgressInfo info;

    explicit ProgressState(ProgressCallback callback) : _callback(std::move(callback)) {}

    auto hasCallback() const -> bool { return static_cast<bool>(_callback); }

    auto error() const -> ErrorCode { return _error; }

    auto report(bool force = true) -> VoidResult {
        if (_error != ErrorCode::Ok)
            return _error;
        if (!_callback)
            return {};
        const auto now = std::chrono::steady_clock::now();
        const bool boundary = info.phase != _lastPhase || info.currentItem != _lastItem ||
                              (!_lastItemBytes && info.currentItemBytes) ||
                              (!_lastPhaseBytes && info.phaseBytesWritten);
        if (!force && !boundary && info.totalBytesProcessed - _lastBytes < (4u << 20) &&
            now - _lastReport < std::chrono::milliseconds(16))
            return {};
        _lastReport = now;
        _lastPhase = info.phase;
        _lastItem = info.currentItem;
        _lastBytes = info.totalBytesProcessed;
        _lastItemBytes = info.currentItemBytes;
        _lastPhaseBytes = info.phaseBytesWritten;
        try {
            if (_callback && !_callback(info))
                _error = ErrorCode::ProgressAbort;
        } catch (const std::bad_alloc&) { _error = ErrorCode::OutOfMemory; } catch (...) {
            _error = ErrorCode::Fail;
        }
        return _error == ErrorCode::Ok ? VoidResult{} : VoidResult{_error};
    }

    auto advance(uint64_t bytes) -> VoidResult {
        info.currentItemBytes += bytes;
        info.totalBytesProcessed += bytes;
        // Stream formats can have unknown uncompressed sizes in their headers.
        if (info.currentItemBytes > info.currentItemTotalBytes) {
            info.totalBytesExpected += info.currentItemBytes - info.currentItemTotalBytes;
            info.currentItemTotalBytes = info.currentItemBytes;
        }
        if (info.phase == ProgressPhase::Writing) {
            info.totalBytesWritten += bytes;
            info.phaseBytesWritten = info.currentItemBytes;
            info.phaseBytesExpected = info.currentItemTotalBytes;
        }
        return report(false);
    }
};

} // namespace mlib7z::detail
