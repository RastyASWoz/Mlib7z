// lib7z/io/FileIO.h — Platform-abstracted file I/O
// Replaces: CPP/Windows/FileIO.h (CInFile / COutFile)
// Uses PIMPL to hide Win32 / POSIX implementation details.
// IMPORTANT: All special member functions are out-of-line in FileIO.cpp
// because the PIMPL Impl struct is incomplete in this header.

#ifndef LIB7Z_IO_FILEIO_H
#define LIB7Z_IO_FILEIO_H

#include "lib7z/types.h"

#include <memory>

namespace lib7z::io {

// ---- Seek Origin ----
enum class SeekOrigin : int { Set = 0, Cur = 1, End = 2 };

// ---- FileReader (replaces CInFile) ----
class FileReader {
    struct Impl;
    std::unique_ptr<Impl> _impl;

  public:
    FileReader();
    ~FileReader();
    FileReader(const FileReader&) = delete;
    FileReader& operator=(const FileReader&) = delete;
    FileReader(FileReader&&) noexcept;
    FileReader& operator=(FileReader&&) noexcept;

    auto clone() const -> std::unique_ptr<FileReader>;
    auto open(const char* path) -> VoidResult;
    auto openShared(const char* path, bool shareForWrite) -> VoidResult;
    auto close() -> void;
    auto read(Byte* buffer, SizeT size) -> Result<SizeT>;
    auto readFull(Byte* buffer, SizeT size) -> VoidResult;
    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64>;
    auto position() -> Result<UInt64>;
    auto size() -> Result<UInt64>;
    auto isOpen() const -> bool;
};

// ---- FileWriter (replaces COutFile) ----
class FileWriter {
    struct Impl;
    std::unique_ptr<Impl> _impl;

  public:
    FileWriter();
    ~FileWriter();
    FileWriter(const FileWriter&) = delete;
    FileWriter& operator=(const FileWriter&) = delete;
    FileWriter(FileWriter&&) noexcept;
    FileWriter& operator=(FileWriter&&) noexcept;

    auto createNew(const char* path) -> VoidResult;
    auto createAlways(const char* path) -> VoidResult;
    auto openExisting(const char* path) -> VoidResult;
    auto close() -> void;
    auto write(const Byte* data, SizeT size) -> Result<SizeT>;
    auto writeFull(const Byte* data, SizeT size) -> VoidResult;
    auto seek(Int64 offset, SeekOrigin origin) -> Result<UInt64>;
    auto setEndOfFile() -> VoidResult;
    auto setLength(UInt64 length) -> VoidResult;
    auto preallocate(UInt64 length) -> VoidResult;
    auto setMTime(const FileTime& mTime) -> VoidResult;
    auto isOpen() const -> bool;
};

} // namespace lib7z::io

#endif // LIB7Z_IO_FILEIO_H
