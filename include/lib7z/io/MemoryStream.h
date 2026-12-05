// lib7z/io/MemoryStream.h — In-memory stream implementations
// Replaces: CPP/7zip/Common/StreamObjects.h (CBufInStream, CDynBufSeqOutStream)

#ifndef LIB7Z_IO_MEMORYSTREAM_H
#define LIB7Z_IO_MEMORYSTREAM_H

#include "lib7z/io/Stream.h"
#include <cstring>

#include <vector>

namespace lib7z::io {

// MemoryReader — reads from an existing byte buffer.
// Replaces CBufInStream + IInStream wrapper.
class MemoryReader : public RandomAccessReader {
    const Byte* _data;
    SizeT _size;
    SizeT _position;

  public:
    // Construct from existing memory (does NOT copy — caller owns lifetime)
    MemoryReader(const Byte* data, SizeT size) : _data(data), _size(size), _position(0) { registerReaderClone(*this); }

    // Construct from a vector (references its data — caller owns lifetime)
    explicit MemoryReader(const std::vector<Byte>& vec) : MemoryReader(vec.data(), vec.size()) {}
    MemoryReader(const MemoryReader& other) : MemoryReader(other._data, other._size) { _position = other._position; }
    auto operator=(const MemoryReader&) -> MemoryReader& = default;
    ~MemoryReader() override { unregisterReaderClone(*this); }

    auto clone() const -> std::unique_ptr<RandomAccessReader> {
        return std::make_unique<MemoryReader>(_data, _size);
    }

    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
        SizeT avail = _size - _position;
        SizeT toRead = std::min(size, avail);
        if (toRead > 0) {
            std::memcpy(buffer, _data + _position, toRead);
            _position += toRead;
        }
        return toRead;
    }

    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override {
        Int64 newPos = _position;
        switch (origin) {
        case SeekOrigin::Set:
            newPos = offset;
            break;
        case SeekOrigin::Cur:
            newPos += offset;
            break;
        case SeekOrigin::End:
            newPos = static_cast<Int64>(_size) + offset;
            break;
        }
        if (newPos < 0)
            newPos = 0;
        if (newPos > static_cast<Int64>(_size))
            newPos = static_cast<Int64>(_size);
        _position = static_cast<SizeT>(newPos);
        return static_cast<UInt64>(_position);
    }

    auto size() -> Result<UInt64> override { return static_cast<UInt64>(_size); }
};

// MemoryWriter — writes to a growable byte buffer (owned).
// Replaces CDynBufSeqOutStream.
class MemoryWriter : public SequentialWriter {
    std::vector<Byte> _buffer;

  public:
    MemoryWriter() = default;
    explicit MemoryWriter(size_t reserveSize) { _buffer.reserve(reserveSize); }

    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        _buffer.insert(_buffer.end(), data, data + size);
        return size;
    }

    auto data() const -> const Byte* { return _buffer.data(); }
    auto size() const -> SizeT { return _buffer.size(); }
    auto buffer() -> std::vector<Byte>& { return _buffer; }
    auto buffer() const -> const std::vector<Byte>& { return _buffer; }

    // Take ownership of the buffer
    auto takeBuffer() -> std::vector<Byte> { return std::move(_buffer); }
};

} // namespace lib7z::io

#endif // LIB7Z_IO_MEMORYSTREAM_H
