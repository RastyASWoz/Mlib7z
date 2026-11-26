#pragma once

#include "lib7z/codec/Coder.h"
#include "lib7z/io/FileStream.h"

#include "7zCrc.h"

#include <atomic>
#include <filesystem>
#include <random>

namespace lib7z::archive {

class CheckedInput : public io::SequentialReader {
    io::SequentialReader& _in;
    UInt32 _crc = CRC_INIT_VAL;
    UInt64 _size = 0;

  public:
    explicit CheckedInput(io::SequentialReader& input) : _in(input) {}
    auto crc() const -> UInt32 { return CRC_GET_DIGEST(_crc); }
    auto size() const -> UInt64 { return _size; }

    auto read(Byte* data, SizeT size) -> Result<SizeT> override {
        auto result = _in.read(data, size);
        if (!result)
            return result.error();
        if (*result)
            _crc = CrcUpdate(_crc, data, *result);
        _size += *result;
        return *result;
    }
};

class CountedOutput : public io::SequentialWriter {
    io::SequentialWriter& _out;
    UInt64 _size = 0;

  public:
    explicit CountedOutput(io::SequentialWriter& out) : _out(out) {}
    auto size() const -> UInt64 { return _size; }

    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        Z7_TRY(_out.writeExact(data, size));
        _size += size;
        return size;
    }
};

class OffsetProgress : public codec::IProgress {
    codec::IProgress* _progress;
    UInt64 _input, _output;

  public:
    OffsetProgress(codec::IProgress* progress, UInt64 input, UInt64 output)
        : _progress(progress), _input(input), _output(output) {}

    auto onProgress(const UInt64* input, const UInt64* output) -> bool override {
        if (!_progress)
            return true;
        const bool hasInput = input && *input != UInt64(-1);
        const bool hasOutput = output && *output != UInt64(-1);
        const UInt64 in = _input + (hasInput ? *input : 0);
        const UInt64 out = _output + (hasOutput ? *output : 0);
        return _progress->onProgress(hasInput ? &in : nullptr, hasOutput ? &out : nullptr);
    }
};

inline auto copyStream(io::SequentialReader& in, io::SequentialWriter& out, codec::IProgress* progress = nullptr,
                       bool reportCounts = true) -> VoidResult {
    Byte buffer[64 * 1024];
    UInt64 done = 0;
    for (;;) {
        auto result = in.read(buffer, sizeof(buffer));
        if (!result)
            return result.error();
        if (!*result)
            return {};
        Z7_TRY(out.writeExact(buffer, *result));
        done += *result;
        const auto* count = reportCounts ? &done : nullptr;
        if (progress && !progress->onProgress(count, count))
            return ErrorCode::ProgressAbort;
    }
}

class TemporaryStream {
    std::filesystem::path _path;
    io::FileOutStream _output;
    io::FileInStream _input;

  public:
    TemporaryStream() = default;
    TemporaryStream(const TemporaryStream&) = delete;
    auto operator=(const TemporaryStream&) -> TemporaryStream& = delete;
    ~TemporaryStream() {
        if (_path.empty())
            return;
        _input.close();
        _output.close();
        std::error_code ignored;
        std::filesystem::remove(_path, ignored);
    }

    auto open() -> VoidResult {
        std::error_code error;
        const auto directory = std::filesystem::temp_directory_path(error);
        if (error)
            return ErrorCode::WriteError;
        static std::atomic<UInt64> sequence{0};
        std::random_device random;
        for (unsigned i = 0; i < 32; ++i) {
            auto path = directory / ("mlib7z-stream-" + std::to_string(random()) + "-" +
                                     std::to_string(sequence.fetch_add(1)) + ".tmp");
            auto result = _output.createNew(path.u8string().c_str());
            if (result) {
                _path = std::move(path);
                return {};
            }
            if (!std::filesystem::exists(path, error))
                return result.error();
        }
        return ErrorCode::WriteError;
    }

    auto output() -> io::FileOutStream& { return _output; }

    auto rewind() -> VoidResult {
        if (_input.isOpen()) {
            auto result = _input.seek(0, io::SeekOrigin::Set);
            return result ? VoidResult{} : VoidResult{result.error()};
        }
        _output.close();
        return _input.open(_path.u8string().c_str());
    }

    auto input() -> io::FileInStream& { return _input; }
};

} // namespace lib7z::archive
