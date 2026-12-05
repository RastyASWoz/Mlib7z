// FileIO.cpp — Platform-specific file I/O implementation
// Win32 backend: CreateFile / ReadFile / WriteFile
// POSIX backend: open / read / write

#include "lib7z/io/FileIO.h"
#include "lib7z/time/FileTime.h"

#include <algorithm>
#include <filesystem>
#include <limits>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
#else
    #include <cerrno>
    #include <fcntl.h>
    #include <sys/stat.h>
    #include <unistd.h>
    #ifndef O_BINARY
        #define O_BINARY 0
    #endif
#endif

namespace lib7z::io {
namespace {

enum class CreateDisposition { CreateNew, CreateAlways, OpenExisting };

#ifdef _WIN32
auto extendedPath(std::wstring path) -> std::wstring {
    if (!path.empty() && path.back() == L'\0')
        path.pop_back();
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (path.size() >= 240 && path.size() >= 3 && path[1] == L':' && path[2] == L'\\')
        return L"\\\\?\\" + std::filesystem::path(path).lexically_normal().native();
    return path;
}

DWORD toWin32Disposition(CreateDisposition cd) {
    switch (cd) {
    case CreateDisposition::CreateNew:
        return CREATE_NEW;
    case CreateDisposition::CreateAlways:
        return CREATE_ALWAYS;
    case CreateDisposition::OpenExisting:
        return OPEN_EXISTING;
    }
    return OPEN_EXISTING;
}
#endif

#ifdef _WIN32
using FileHandle = HANDLE;
#else
using FileHandle = int;
#endif

auto seekFile(FileHandle file, Int64 offset, SeekOrigin origin) -> Result<UInt64> {
#ifdef _WIN32
    DWORD moveMethod;
    switch (origin) {
    case SeekOrigin::Set:
        moveMethod = FILE_BEGIN;
        break;
    case SeekOrigin::Cur:
        moveMethod = FILE_CURRENT;
        break;
    case SeekOrigin::End:
        moveMethod = FILE_END;
        break;
    default:
        return ErrorCode::InvalidArg;
    }
    LARGE_INTEGER li;
    li.QuadPart = offset;
    LARGE_INTEGER newPos;
    if (!SetFilePointerEx(file, li, &newPos, moveMethod))
        return ErrorCode::Fail;
    return static_cast<UInt64>(newPos.QuadPart);
#else
    int whence;
    switch (origin) {
    case SeekOrigin::Set:
        whence = SEEK_SET;
        break;
    case SeekOrigin::Cur:
        whence = SEEK_CUR;
        break;
    case SeekOrigin::End:
        whence = SEEK_END;
        break;
    default:
        return ErrorCode::InvalidArg;
    }
    off_t res = lseek(file, offset, whence);
    if (res == (off_t)-1)
        return ErrorCode::Fail;
    return static_cast<UInt64>(res);
#endif
}

} // anonymous namespace

// ====================================================================
// FileReader Implementation
// ====================================================================

struct FileReader::Impl {
#ifdef _WIN32
    HANDLE handle;
#else
    int fd;
    std::string path;
#endif

    Impl()
        :
#ifdef _WIN32
          handle(INVALID_HANDLE_VALUE)
#else
          fd(-1)
#endif
    {
    }

    ~Impl() {
        if (isOpen()) {
#ifdef _WIN32
            CloseHandle(handle);
#else
            ::close(fd);
#endif
        }
    }

    bool isOpen() const {
#ifdef _WIN32
        return handle != INVALID_HANDLE_VALUE;
#else
        return fd != -1;
#endif
    }
};

FileReader::FileReader() : _impl(std::make_unique<Impl>()) {}
FileReader::~FileReader() = default;
FileReader::FileReader(FileReader&&) noexcept = default;
FileReader& FileReader::operator=(FileReader&&) noexcept = default;

auto FileReader::clone() const -> std::unique_ptr<FileReader> {
    if (!_impl || !_impl->isOpen()) return nullptr;
    auto copy = std::make_unique<FileReader>();
#ifdef _WIN32
    copy->_impl->handle = ReOpenFile(_impl->handle, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_FLAG_SEQUENTIAL_SCAN);
    if (!copy->isOpen()) return nullptr;
#else
    // Reopen and verify identity; dup() would share the kernel file position.
    if (!copy->open(_impl->path.c_str())) return nullptr;
    struct stat original, reopened;
    if (fstat(_impl->fd, &original) || fstat(copy->_impl->fd, &reopened) ||
        original.st_dev != reopened.st_dev || original.st_ino != reopened.st_ino) return nullptr;
#endif
    return copy;
}

auto FileReader::open(const char* path) -> VoidResult {
    if (_impl->isOpen()) {
        _impl->~Impl();
        new (_impl.get()) Impl();
    }

#ifdef _WIN32
    int wideLen = MultiByteToWideChar(CP_UTF8, 0, path, -1, nullptr, 0);
    if (wideLen == 0)
        return ErrorCode::InvalidArg;
    std::wstring wpath(wideLen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath.data(), wideLen);
    wpath = extendedPath(std::move(wpath));

    _impl->handle = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (_impl->handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return ErrorCode::FileNotFound;
        if (err == ERROR_ACCESS_DENIED)
            return ErrorCode::AccessDenied;
        return ErrorCode::Fail;
    }
#else
    _impl->path = path;
    _impl->fd = ::open(path, O_RDONLY | O_BINARY);
    if (_impl->fd == -1) {
        if (errno == ENOENT)
            return ErrorCode::FileNotFound;
        if (errno == EACCES)
            return ErrorCode::AccessDenied;
        return ErrorCode::Fail;
    }
#if defined(__linux__)
    // Advisory only: filesystems may decline the sequential read-ahead hint.
    (void)::posix_fadvise(_impl->fd, 0, 0, POSIX_FADV_SEQUENTIAL);
#endif
#endif
    return {};
}

auto FileReader::openShared(const char* path, bool shareForWrite) -> VoidResult {
    (void)shareForWrite;
    return open(path);
}

auto FileReader::close() -> void {
#ifdef _WIN32
    if (_impl->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(_impl->handle);
        _impl->handle = INVALID_HANDLE_VALUE;
    }
#else
    if (_impl->fd != -1) {
        ::close(_impl->fd);
        _impl->fd = -1;
    }
#endif
}

auto FileReader::read(Byte* buffer, SizeT size) -> Result<SizeT> {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;
    if (size == 0)
        return SizeT{0};

#ifdef _WIN32
    DWORD bytesRead = 0;
    if (!ReadFile(_impl->handle, buffer, static_cast<DWORD>(size), &bytesRead, nullptr))
        return ErrorCode::ReadError;
    return static_cast<SizeT>(bytesRead);
#else
    ssize_t n;
    do {
        n = ::read(_impl->fd, buffer, size);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return ErrorCode::ReadError;
    return static_cast<SizeT>(n);
#endif
}

auto FileReader::readFull(Byte* buffer, SizeT size) -> VoidResult {
    SizeT offset = 0;
    while (offset < size) {
        auto result = read(buffer + offset, size - offset);
        if (!result)
            return result.error();
        SizeT n = result.value();
        if (n == 0)
            return ErrorCode::UnexpectedEnd;
        offset += n;
    }
    return {};
}

auto FileReader::seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;
#ifdef _WIN32
    return seekFile(_impl->handle, offset, origin);
#else
    return seekFile(_impl->fd, offset, origin);
#endif
}

auto FileReader::position() -> Result<UInt64> {
    return seek(0, SeekOrigin::Cur);
}

auto FileReader::size() -> Result<UInt64> {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;

#ifdef _WIN32
    LARGE_INTEGER li;
    if (!GetFileSizeEx(_impl->handle, &li))
        return ErrorCode::Fail;
    return static_cast<UInt64>(li.QuadPart);
#else
    struct stat st;
    if (fstat(_impl->fd, &st) != 0)
        return ErrorCode::Fail;
    return static_cast<UInt64>(st.st_size);
#endif
}

auto FileReader::isOpen() const -> bool {
    return _impl->isOpen();
}

// ====================================================================
// FileWriter Implementation
// ====================================================================

struct FileWriter::Impl {
#ifdef _WIN32
    HANDLE handle;
#else
    int fd;
#endif

    Impl()
        :
#ifdef _WIN32
          handle(INVALID_HANDLE_VALUE)
#else
          fd(-1)
#endif
    {
    }

    ~Impl() {
        if (isOpen()) {
#ifdef _WIN32
            CloseHandle(handle);
#else
            ::close(fd);
#endif
        }
    }

    bool isOpen() const {
#ifdef _WIN32
        return handle != INVALID_HANDLE_VALUE;
#else
        return fd != -1;
#endif
    }

    VoidResult createFile(const char* path, CreateDisposition cd) {
#ifdef _WIN32
        int wideLen = MultiByteToWideChar(CP_UTF8, 0, path, -1, nullptr, 0);
        if (wideLen == 0)
            return ErrorCode::InvalidArg;
        std::wstring wpath(wideLen, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath.data(), wideLen);
        wpath = extendedPath(std::move(wpath));

        handle = CreateFileW(wpath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                             toWin32Disposition(cd), FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED)
                return ErrorCode::AccessDenied;
            if (err == ERROR_DISK_FULL || err == ERROR_HANDLE_DISK_FULL)
                return ErrorCode::DiskFull;
            return ErrorCode::Fail;
        }
        return {};
#else
        int oflag = O_WRONLY;
        if (cd == CreateDisposition::CreateNew)
            oflag |= O_CREAT | O_EXCL;
        else if (cd == CreateDisposition::CreateAlways)
            oflag |= O_CREAT | O_TRUNC;

        fd = ::open(path, oflag, 0666);
        if (fd == -1) {
            if (errno == EACCES)
                return ErrorCode::AccessDenied;
            if (errno == ENOSPC)
                return ErrorCode::DiskFull;
            return ErrorCode::Fail;
        }
        return {};
#endif
    }
};

FileWriter::FileWriter() : _impl(std::make_unique<Impl>()) {}
FileWriter::~FileWriter() = default;
FileWriter::FileWriter(FileWriter&&) noexcept = default;
FileWriter& FileWriter::operator=(FileWriter&&) noexcept = default;

auto FileWriter::createNew(const char* path) -> VoidResult {
    if (_impl->isOpen()) {
        _impl->~Impl();
        new (_impl.get()) Impl();
    }
    return _impl->createFile(path, CreateDisposition::CreateNew);
}

auto FileWriter::createAlways(const char* path) -> VoidResult {
    if (_impl->isOpen()) {
        _impl->~Impl();
        new (_impl.get()) Impl();
    }
    return _impl->createFile(path, CreateDisposition::CreateAlways);
}

auto FileWriter::openExisting(const char* path) -> VoidResult {
    if (_impl->isOpen()) {
        _impl->~Impl();
        new (_impl.get()) Impl();
    }
    return _impl->createFile(path, CreateDisposition::OpenExisting);
}

auto FileWriter::close() -> void {
#ifdef _WIN32
    if (_impl->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(_impl->handle);
        _impl->handle = INVALID_HANDLE_VALUE;
    }
#else
    if (_impl->fd != -1) {
        ::close(_impl->fd);
        _impl->fd = -1;
    }
#endif
}

auto FileWriter::write(const Byte* data, SizeT size) -> Result<SizeT> {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;
    if (size == 0)
        return SizeT{0};

#ifdef _WIN32
    DWORD bytesWritten = 0;
    if (!WriteFile(_impl->handle, data, static_cast<DWORD>(size), &bytesWritten, nullptr))
        return ErrorCode::WriteError;
    return static_cast<SizeT>(bytesWritten);
#else
    ssize_t n;
    do {
        n = ::write(_impl->fd, data, size);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return ErrorCode::WriteError;
    return static_cast<SizeT>(n);
#endif
}

auto FileWriter::writeFull(const Byte* data, SizeT size) -> VoidResult {
    SizeT offset = 0;
    while (offset < size) {
        auto result = write(data + offset, size - offset);
        if (!result)
            return result.error();
        SizeT n = result.value();
        if (n == 0)
            return ErrorCode::WriteError;
        offset += n;
    }
    return {};
}

auto FileWriter::seek(Int64 offset, SeekOrigin origin) -> Result<UInt64> {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;
#ifdef _WIN32
    return seekFile(_impl->handle, offset, origin);
#else
    return seekFile(_impl->fd, offset, origin);
#endif
}

auto FileWriter::setEndOfFile() -> VoidResult {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;

#ifdef _WIN32
    if (!SetEndOfFile(_impl->handle))
        return ErrorCode::Fail;
#else
    off_t pos = lseek(_impl->fd, 0, SEEK_CUR);
    if (pos == (off_t)-1)
        return ErrorCode::Fail;
    if (ftruncate(_impl->fd, pos) != 0)
        return ErrorCode::Fail;
#endif
    return {};
}

auto FileWriter::setLength(UInt64 length) -> VoidResult {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;

#ifdef _WIN32
    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(length);
    if (!SetFilePointerEx(_impl->handle, li, nullptr, FILE_BEGIN))
        return ErrorCode::Fail;
    if (!SetEndOfFile(_impl->handle))
        return ErrorCode::Fail;
#else
    if (ftruncate(_impl->fd, static_cast<off_t>(length)) != 0)
        return ErrorCode::Fail;
#endif
    return {};
}

auto FileWriter::preallocate(UInt64 length) -> VoidResult {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;

#ifdef _WIN32
    if (length > static_cast<UInt64>((std::numeric_limits<LONGLONG>::max)()))
        return ErrorCode::InvalidArg;
    LARGE_INTEGER offset;
    offset.QuadPart = static_cast<LONGLONG>(length);
    if (!SetFilePointerEx(_impl->handle, offset, nullptr, FILE_BEGIN))
        return ErrorCode::Fail;
    const BOOL allocated = SetEndOfFile(_impl->handle);
    // Reset even after allocation fails: callers may continue streaming writes.
    offset.QuadPart = 0;
    const BOOL rewound = SetFilePointerEx(_impl->handle, offset, nullptr, FILE_BEGIN);
    if (!allocated || !rewound)
        return ErrorCode::Fail;
#else
    if (length > static_cast<UInt64>((std::numeric_limits<off_t>::max)()))
        return ErrorCode::InvalidArg;
    const auto size = static_cast<off_t>(length);
    int allocated;
    #if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
        defined(__DragonFly__)
    allocated = ftruncate(_impl->fd, size);
    #else
    do {
        allocated = posix_fallocate(_impl->fd, 0, size);
    } while (allocated == EINTR);
    if (allocated != 0)
        allocated = ftruncate(_impl->fd, size);
    #endif
    const auto position = lseek(_impl->fd, 0, SEEK_SET);
    if (allocated != 0 || position == static_cast<off_t>(-1))
        return ErrorCode::Fail;
#endif
    return {};
}

auto FileWriter::setMTime(const FileTime& mTime) -> VoidResult {
    if (!_impl->isOpen())
        return ErrorCode::InvalidArg;
    const auto ticks = time::toNtfs(mTime);
    if (!ticks)
        return {};
#ifdef _WIN32
    const FILETIME stamp{static_cast<DWORD>(*ticks), static_cast<DWORD>(*ticks >> 32)};
    if (!SetFileTime(_impl->handle, nullptr, nullptr, &stamp))
        return ErrorCode::WriteError;
#else
    const auto seconds = static_cast<Int64>(*ticks / time::kTicksPerSecond) - time::kUnixEpochSeconds;
    const timespec times[2]{{0, UTIME_OMIT},
        {static_cast<time_t>(seconds), static_cast<long>((*ticks % time::kTicksPerSecond) * 100)}};
    if (::futimens(_impl->fd, times) != 0)
        return ErrorCode::WriteError;
#endif
    return {};
}

auto FileWriter::isOpen() const -> bool {
    return _impl->isOpen();
}

} // namespace lib7z::io
