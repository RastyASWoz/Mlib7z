// lib7z/io/FileStream.h — FileReader/FileWriter → Stream adapters
// Replaces: CPP/7zip/Common/FileStreams.h (CInFileStream, COutFileStream)

#ifndef LIB7Z_IO_FILESTREAM_H
#define LIB7Z_IO_FILESTREAM_H

#include "lib7z/io/FileIO.h"
#include "lib7z/io/Stream.h"

#include <utility>

namespace lib7z::io {

// FileInStream — adapts FileReader into RandomAccessReader
class FileInStream : public RandomAccessReader {
    FileReader _file;

  public:
    FileInStream();
    explicit FileInStream(FileReader&& file);
    ~FileInStream() override;

    auto clone() const -> std::unique_ptr<RandomAccessReader> {
        auto file = _file.clone();
        return file ? std::make_unique<FileInStream>(std::move(*file)) : nullptr;
    }
    auto open(const char* path) -> VoidResult { return _file.open(path); }
    auto close() -> void { _file.close(); }
    auto isOpen() const -> bool { return _file.isOpen(); }

    auto read(Byte* buffer, SizeT size) -> Result<SizeT> override { return _file.read(buffer, size); }
    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override { return _file.seek(offset, origin); }
    auto size() -> Result<UInt64> override { return _file.size(); }
};

// FileOutStream — adapts FileWriter into RandomAccessWriter
class FileOutStream : public RandomAccessWriter {
    FileWriter _file;

  public:
    FileOutStream();
    explicit FileOutStream(FileWriter&& file);
    ~FileOutStream() override;

    auto createNew(const char* path) -> VoidResult { return _file.createNew(path); }
    auto createAlways(const char* path) -> VoidResult { return _file.createAlways(path); }
    auto openExisting(const char* path) -> VoidResult { return _file.openExisting(path); }
    auto preallocate(UInt64 length) -> VoidResult { return _file.preallocate(length); }
    auto setMTime(const FileTime& mTime) -> VoidResult { return _file.setMTime(mTime); }
    auto close() -> void { _file.close(); }
    auto isOpen() const -> bool { return _file.isOpen(); }

    auto write(const Byte* data, SizeT size) -> Result<SizeT> override { return _file.write(data, size); }
    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> override { return _file.seek(offset, origin); }
    auto setSize(UInt64 length) -> VoidResult override { return _file.setLength(length); }
    auto flush() -> VoidResult override { return _file.setEndOfFile(); }
};

} // namespace lib7z::io

#endif // LIB7Z_IO_FILESTREAM_H
