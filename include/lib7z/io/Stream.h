// lib7z/io/Stream.h — Modern stream abstractions
// Replaces: CPP/7zip/IStream.h (13 COM interfaces)
//   ISequentialInStream  → SequentialReader
//   ISequentialOutStream → SequentialWriter
//   IInStream            → RandomAccessReader (extends SequentialReader)
//   IOutStream           → RandomAccessWriter (extends SequentialWriter)
//   IStreamGetSize       → merged into RandomAccessReader::size()
//   IOutStreamFinish     → merged into SequentialWriter::flush()
//   IStreamGetProps*     → merged into stream metadata
//   IStreamSetRestriction → writeRestriction() on RandomAccessWriter

#ifndef LIB7Z_IO_STREAM_H
#define LIB7Z_IO_STREAM_H

#include "lib7z/io/FileIO.h"
#include "lib7z/types.h"

#include <memory>
#include <optional>
#include <vector>

namespace lib7z::io {

// ====================================================================
// SequentialReader — replaces ISequentialInStream
// ====================================================================
// Read-only, forward-only stream. Cannot seek.
class SequentialReader {
  public:
    virtual ~SequentialReader() = default;

    // Read up to (size) bytes into buffer.
    // Returns actual bytes read. 0 means end-of-stream.
    // Partial reads are allowed.
    virtual auto read(Byte* buffer, SizeT size) -> Result<SizeT> = 0;

    // Convenience: read exactly (size) bytes or return error
    auto readExact(Byte* buffer, SizeT size) -> VoidResult {
        SizeT offset = 0;
        while (offset < size) {
            auto r = read(buffer + offset, size - offset);
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                return ErrorCode::UnexpectedEnd;
            offset += n;
        }
        return {};
    }

    // Convenience: skip (size) bytes
    auto skip(SizeT size) -> VoidResult {
        std::vector<Byte> buf(std::min(size, SizeT(4096)));
        SizeT remaining = size;
        while (remaining > 0) {
            SizeT chunk = std::min(remaining, SizeT(buf.size()));
            auto r = read(buf.data(), chunk);
            if (!r)
                return r.error();
            if (r.value() == 0)
                return ErrorCode::UnexpectedEnd;
            remaining -= r.value();
        }
        return {};
    }
};

// ====================================================================
// SequentialWriter — replaces ISequentialOutStream
// ====================================================================
// Write-only, forward-only stream. Cannot seek.
class RandomAccessWriter;

class SequentialWriter {
  public:
    virtual ~SequentialWriter() = default;

    // Write (size) bytes from buffer.
    // Returns actual bytes written. Partial writes are allowed.
    virtual auto write(const Byte* data, SizeT size) -> Result<SizeT> = 0;

    // Convenience: write exactly (size) bytes or return error
    auto writeExact(const Byte* data, SizeT size) -> VoidResult {
        SizeT offset = 0;
        while (offset < size) {
            auto r = write(data + offset, size - offset);
            if (!r)
                return r.error();
            if (r.value() == 0)
                return ErrorCode::WriteError;
            offset += r.value();
        }
        return {};
    }

    // Flush any buffered data to the underlying storage.
    // Replaces IOutStreamFinish::OutStreamFinish().
    virtual auto flush() -> VoidResult { return {}; }
    virtual auto randomAccess() -> RandomAccessWriter* { return nullptr; }
};

// ====================================================================
// RandomAccessReader — replaces IInStream
// ====================================================================
// Readable stream with seek support. Extends SequentialReader.
class RandomAccessReader : public SequentialReader {
  public:
    virtual auto volumeOffset(UInt64 disk, UInt64 offset) const -> std::optional<UInt64> {
        return disk == 0 ? std::optional<UInt64>{offset} : std::nullopt;
    }
    // Seek to (offset) relative to (origin). Returns new absolute position.
    virtual auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> = 0;

    // Get total stream size. Replaces IStreamGetSize::GetSize().
    virtual auto size() -> Result<UInt64> = 0;

    // Read at absolute position (does not affect current position)
    virtual auto readAt(UInt64 position, Byte* buffer, SizeT size) -> Result<SizeT> {
        auto savedPos = seek(0, SeekOrigin::Cur);
        if (!savedPos)
            return savedPos.error();
        auto seekResult = seek(static_cast<Int64>(position), SeekOrigin::Set);
        if (!seekResult)
            return seekResult.error();
        auto result = read(buffer, size);
        seek(static_cast<Int64>(savedPos.value()), SeekOrigin::Set);
        return result;
    }
};

// Optional cloning with an independent cursor at zero. Capabilities are
// registered by constructors and removed by destructors; no vtable changes.
// Subclasses that change input semantics must unregister the inherited factory
// or register their own. The caller keeps the source alive throughout cloning.
using ReaderCloneFactory = std::unique_ptr<RandomAccessReader> (*)(const RandomAccessReader&);
auto registerReaderClone(const RandomAccessReader& reader, ReaderCloneFactory factory) -> void;
auto unregisterReaderClone(const RandomAccessReader& reader) noexcept -> void;
template<class Reader> auto registerReaderClone(const Reader& reader) -> void {
    registerReaderClone(reader, [](const RandomAccessReader& source) -> std::unique_ptr<RandomAccessReader> {
        return static_cast<const Reader&>(source).clone();
    });
}
auto cloneReader(const RandomAccessReader& reader) -> std::unique_ptr<RandomAccessReader>;

// ====================================================================
// RandomAccessWriter — replaces IOutStream
// ====================================================================
// Writable stream with seek support. Extends SequentialWriter.
class RandomAccessWriter : public SequentialWriter {
  public:
    auto randomAccess() -> RandomAccessWriter* override { return this; }

    // Seek to (offset) relative to (origin). Returns new absolute position.
    virtual auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> = 0;

    // Set the stream size (truncate or extend).
    // Replaces IOutStream::SetSize().
    virtual auto setSize(UInt64 newSize) -> VoidResult = 0;

    // Set write restriction region [begin, end).
    // Replaces IStreamSetRestriction::SetRestriction().
    // (begin == end) means no restriction.
    virtual auto setWriteRestriction(UInt64 begin, UInt64 end) -> VoidResult {
        (void)begin;
        (void)end;
        return {};
    }
};

// ====================================================================
// Stream metadata — replaces IStreamGetProps / IStreamGetProps2 / IStreamGetProp
// ====================================================================
struct StreamProps {
    std::optional<UInt64> size;
    std::optional<UInt64> volId;
    std::optional<UInt64> fileIdLow;
    std::optional<UInt64> fileIdHigh;
    std::optional<UInt32> numLinks;
    std::optional<UInt32> attrib;
    std::optional<FileTime> cTime;
    std::optional<FileTime> aTime;
    std::optional<FileTime> mTime;
};

} // namespace lib7z::io

#endif // LIB7Z_IO_STREAM_H
