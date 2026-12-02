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
    std::vector<std::optional<UInt64>> _positions;
    UInt64 _position = 0;

  public:
    ConcatenatedReader() { registerReaderClone(*this); }
    ConcatenatedReader(ConcatenatedReader&& other) : ConcatenatedReader() { *this = std::move(other); }
    auto operator=(ConcatenatedReader&& other) -> ConcatenatedReader& {
        if (this != &other) {
            _streams = std::move(other._streams);
            _starts.swap(other._starts);
            _positions = std::move(other._positions);
            _position = other._position;
            other._starts.resize(1);
            other._starts[0] = other._position = 0;
        }
        return *this;
    }
    ~ConcatenatedReader() override { unregisterReaderClone(*this); }
    auto clone() const -> std::unique_ptr<RandomAccessReader> {
        auto result = std::make_unique<ConcatenatedReader>();
        for (const auto& stream : _streams) {
            auto copy = cloneReader(*stream);
            if (!copy || !result->append(std::move(copy))) return nullptr;
        }
        return result;
    }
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
        _positions.emplace_back();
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
            UInt64 local = _position - _starts[index];
            if (!_positions[index] || *_positions[index] != local) {
                auto position = _streams[index]->seek((Int64)local, SeekOrigin::Set);
                if (!position) { _positions[index].reset(); return position.error(); }
                _positions[index] = position.value();
            }
            SizeT chunk = (SizeT)std::min<UInt64>(length - done, _starts[index + 1] - _position);
            auto result = _streams[index]->read(buffer + done, chunk);
            if (!result) {
                _positions[index].reset();
                return result.error();
            }
            if (!result.value())
                return ErrorCode::UnexpectedEnd;
            done += result.value();
            _position += result.value();
            _positions[index] = local + result.value();
        }
        return done;
    }
    auto readAt(UInt64 position, Byte* buffer, SizeT length) -> Result<SizeT> override {
        const UInt64 saved = _position;
        _position = position;
        auto result = read(buffer, length);
        _position = saved;
        return result;
    }
};
} // namespace lib7z::io
#endif
