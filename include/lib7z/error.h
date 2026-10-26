// lib7z/error.h — Error handling utilities
// Conversion between lib7z::ErrorCode and string descriptions

#ifndef LIB7Z_ERROR_H
#define LIB7Z_ERROR_H

#include "types.h"

#include <string_view>

namespace lib7z {

// Human-readable error message for each ErrorCode
inline constexpr auto errorMessage(ErrorCode code) -> std::string_view {
    switch (code) {
    case ErrorCode::Ok:
        return "Success";
    case ErrorCode::DataError:
        return "Data error";
    case ErrorCode::UnexpectedEnd:
        return "Unexpected end of data";
    case ErrorCode::OutputEof:
        return "Output end of file";
    case ErrorCode::CRCError:
        return "CRC error";
    case ErrorCode::ArchiveError:
        return "Archive error";
    case ErrorCode::NoArchive:
        return "No archive found";
    case ErrorCode::OutOfMemory:
        return "Out of memory";
    case ErrorCode::Unsupported:
        return "Unsupported method";
    case ErrorCode::InvalidArg:
        return "Invalid argument";
    case ErrorCode::ReadError:
        return "Read error";
    case ErrorCode::WriteError:
        return "Write error";
    case ErrorCode::ProgressAbort:
        return "Operation aborted";
    case ErrorCode::Fail:
        return "Operation failed";
    case ErrorCode::ThreadError:
        return "Thread error";
    case ErrorCode::WrongPassword:
        return "Wrong password";
    case ErrorCode::PasswordRequired:
        return "Password required";
    case ErrorCode::VolumeMissing:
        return "Missing volume in multi-part archive";
    case ErrorCode::NotImplemented:
        return "Not implemented";
    case ErrorCode::ClassNotAvailable:
        return "Class not available";
    case ErrorCode::InternalError:
        return "Internal error";
    case ErrorCode::AccessDenied:
        return "Access denied";
    case ErrorCode::FileNotFound:
        return "File not found";
    case ErrorCode::DiskFull:
        return "Disk full";
    }
    return "Unknown error";
}

// Convert ErrorCode to integer (for C API interop)
inline auto toInt(ErrorCode code) -> Int32 {
    return static_cast<Int32>(code);
}

// Convert integer to ErrorCode
inline auto fromInt(Int32 val) -> ErrorCode {
    return static_cast<ErrorCode>(val);
}

} // namespace lib7z

#endif // LIB7Z_ERROR_H
