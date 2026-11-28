#ifndef LIB7Z_IO_CONCATENATEDSTREAM_H
#define LIB7Z_IO_CONCATENATEDSTREAM_H
#include "lib7z/io/Stream.h"

#include <algorithm>
#include <limits>

namespace lib7z::io {
// Seekable logical input spanning independent volume streams, without copying
// their contents or assuming that a single read fits in one physical volume.
class ConcatenatedReader : public RandomAccessReader {
    std::vector<std::unique_ptr<RandomAccessReader>> _streams;
    std::vector<UInt64> _starts{0};
    UInt64 _position = 0;

  public:
    auto volumeCount() const -> SizeT { return _streams.size(); }
    auto volumeOffset(UInt64 disk, UInt64 offset) const -> std::optional<UInt64> override {
        if (disk == 0)
            return offset <= _starts.back() ? std::optional<UInt64>{offset} : std::nullopt;
        if (disk >= _streams.size() || offset > _starts[disk + 1] - _starts[disk])
            return {};
        return _starts[disk] + offset;
    }
    auto append(std::unique_ptr<RandomAccessReader> stream) -> VoidResult {
        auto length = stream->size();
        if (!length)
            return length.error();
        if (length.value() > (UInt64)std::numeric_limits<Int64>::max() - _starts.back())
            return ErrorCode::Unsupported;
        _starts.push_back(_starts.back() + length.value());
        _streams.push_back(std::move(stream));
        return {};
    }
    auto size() -> Result<UInt64> override { return _starts.back(); }
    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override {
        UInt64 base = origin == SeekOrigin::Set ? 0 : (origin == SeekOrigin::Cur ? _position : _starts.back());
        if (offset < 0) {
            UInt64 magnitude = (UInt64)(-(offset + 1)) + 1;
            if (magnitude > base)
                return ErrorCode::InvalidArg;
            _position = base - magnitude;
        } else {
            if ((UInt64)offset > (UInt64)std::numeric_limits<Int64>::max() - base)
                return ErrorCode::InvalidArg;
            _position = base + (UInt64)offset;
        }
        return _position;
    }
    auto read(Byte* buffer, SizeT length) -> Result<SizeT> override {
        SizeT done = 0;
        while (done < length && _position < _starts.back()) {
            auto it = std::upper_bound(_starts.begin(), _starts.end(), _position);
            SizeT index = (SizeT)(it - _starts.begin() - 1);
            auto position = _streams[index]->seek((Int64)(_position - _starts[index]), SeekOrigin::Set);
            if (!position)
                return position.error();
            SizeT chunk = (SizeT)std::min<UInt64>(length - done, _starts[index + 1] - _position);
            auto result = _streams[index]->read(buffer + done, chunk);
            if (!result)
                return result.error();
            if (!result.value())
                return ErrorCode::UnexpectedEnd;
            done += result.value();
            _position += result.value();
        }
        return done;
    }
};
} // namespace lib7z::io
#endif
