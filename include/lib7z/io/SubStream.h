// lib7z/io/SubStream.h — Sub-range / limited stream views
// Replaces: CPP/7zip/Common/LimitedStreams.h
//   CLimitedSequentialInStream → SubReader
//   CLimitedSequentialOutStream → (not needed — use offset tracking in caller)

#ifndef LIB7Z_IO_SUBSTREAM_H
#define LIB7Z_IO_SUBSTREAM_H

#include "lib7z/io/Stream.h"

#include <algorithm>
#include <limits>

namespace lib7z::io {

// Owning view whose logical origin is the archive signature in the parent.
class OffsetSubStream : public RandomAccessReader {
    std::unique_ptr<RandomAccessReader> _reader;
    UInt64 _baseOffset;
    UInt64 _position = 0;

  public:
    OffsetSubStream(std::unique_ptr<RandomAccessReader> reader, UInt64 baseOffset)
        : _reader(std::move(reader)), _baseOffset(baseOffset) { registerReaderClone(*this); }
    OffsetSubStream(OffsetSubStream&& other) : OffsetSubStream(std::move(other._reader), other._baseOffset) {
        _position = other._position;
    }
    auto operator=(OffsetSubStream&& other) -> OffsetSubStream& {
        if (this != &other) {
            _reader = std::move(other._reader);
            _baseOffset = other._baseOffset;
            _position = other._position;
        }
        return *this;
    }
    ~OffsetSubStream() override { unregisterReaderClone(*this); }

    auto clone() const -> std::unique_ptr<RandomAccessReader> {
        auto copy = _reader ? cloneReader(*_reader) : nullptr;
        return copy ? std::make_unique<OffsetSubStream>(std::move(copy), _baseOffset) : nullptr;
    }
    auto baseOffset() const -> UInt64 { return _baseOffset; }

    auto size() -> Result<UInt64> override {
        if (!_reader)
            return ErrorCode::InvalidArg;
        auto length = _reader->size();
        if (!length)
            return length.error();
        return length.value() > _baseOffset ? length.value() - _baseOffset : UInt64{0};
    }

    auto read(Byte* buffer, SizeT length) -> Result<SizeT> override {
        auto available = size();
        if (!available)
            return available.error();
        if (_position >= available.value() || length == 0)
            return SizeT{0};
        if (!buffer)
            return ErrorCode::InvalidArg;
        const auto maxOffset = static_cast<UInt64>(std::numeric_limits<Int64>::max());
        if (_baseOffset > maxOffset || _position > maxOffset - _baseOffset)
            return ErrorCode::InvalidArg;
        const auto count = static_cast<SizeT>(std::min<UInt64>(length, available.value() - _position));
        auto result = _reader->readAt(_baseOffset + _position, buffer, count);
        if (!result)
            return result.error();
        _position += result.value();
        return result.value();
    }

    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override {
        UInt64 base = 0;
        switch (origin) {
        case SeekOrigin::Set:
            break;
        case SeekOrigin::Cur:
            base = _position;
            break;
        case SeekOrigin::End: {
            auto length = size();
            if (!length)
                return length.error();
            base = length.value();
            break;
        }
        default:
            return ErrorCode::InvalidArg;
        }
        UInt64 position;
        if (offset < 0) {
            const auto magnitude = static_cast<UInt64>(-(offset + 1)) + 1;
            if (magnitude > base)
                return ErrorCode::InvalidArg;
            position = base - magnitude;
        } else {
            const auto maxOffset = static_cast<UInt64>(std::numeric_limits<Int64>::max());
            if (base > maxOffset || static_cast<UInt64>(offset) > maxOffset - base)
                return ErrorCode::InvalidArg;
            position = base + static_cast<UInt64>(offset);
        }
        _position = position;
        return _position;
    }
};

// SubReader — provides a windowed view into a parent RandomAccessReader.
// The view starts at (baseOffset) and spans (windowSize) bytes.
// Reads and seeks are relative to the window start.
class SubReader : public RandomAccessReader {
    RandomAccessReader* _parent;
    UInt64 _baseOffset;
    UInt64 _windowSize;
    UInt64 _position; // relative to base

  public:
    SubReader(RandomAccessReader& parent, UInt64 baseOffset, UInt64 windowSize)
        : _parent(&parent), _baseOffset(baseOffset), _windowSize(windowSize), _position(0) {}

    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
        UInt64 avail = _windowSize - _position;
        SizeT toRead = static_cast<SizeT>(std::min(UInt64(size), avail));
        if (toRead == 0)
            return SizeT{0};

        auto result = _parent->readAt(_baseOffset + _position, buffer, toRead);
        if (!result)
            return result.error();
        _position += result.value();
        return result.value();
    }

    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override {
        Int64 newPos = static_cast<Int64>(_position);
        switch (origin) {
        case SeekOrigin::Set:
            newPos = offset;
            break;
        case SeekOrigin::Cur:
            newPos += offset;
            break;
        case SeekOrigin::End:
            newPos = static_cast<Int64>(_windowSize) + offset;
            break;
        }
        if (newPos < 0)
            return ErrorCode::InvalidArg;
        _position = static_cast<UInt64>(newPos);
        return _position;
    }

    auto size() -> Result<UInt64> override { return _windowSize; }
};

} // namespace lib7z::io

#endif // LIB7Z_IO_SUBSTREAM_H
