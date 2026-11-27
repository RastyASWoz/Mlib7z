#pragma once

#include "lib7z/mlib7z.hpp"

#include <new>

namespace mlib7z::detail {

// Codec adapters may translate stream failures; retain the original callback
// error so cancellation and callback exceptions survive those translations.
class ProgressState {
    ProgressCallback _callback;
    ErrorCode _error = ErrorCode::Ok;

  public:
    ProgressInfo info;

    explicit ProgressState(ProgressCallback callback) : _callback(std::move(callback)) {}

    auto hasCallback() const -> bool { return static_cast<bool>(_callback); }

    auto error() const -> ErrorCode { return _error; }

    auto report() -> VoidResult {
        if (_error != ErrorCode::Ok)
            return _error;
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
        return report();
    }
};

} // namespace mlib7z::detail
