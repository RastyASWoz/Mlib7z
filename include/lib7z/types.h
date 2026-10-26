// lib7z/types.h — Fundamental types for the 7z refactoring project
// Must match C/7zTypes.h exactly for ABI compatibility with the C algorithm layer.

#ifndef LIB7Z_TYPES_H
#define LIB7Z_TYPES_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace lib7z {

// ============================
// Fundamental Integer Types
// ============================
using Byte = std::uint8_t;
using Int16 = std::int16_t;
using UInt16 = std::uint16_t;
using Int32 = std::int32_t;
using UInt32 = std::uint32_t;
using Int64 = std::int64_t;
using UInt64 = std::uint64_t;
using SizeT = std::size_t;

using BoolInt = int;
using SRes = int;

static_assert(sizeof(Byte) == 1);
static_assert(sizeof(Int32) == 4);
static_assert(sizeof(UInt32) == 4);
static_assert(sizeof(Int64) == 8);
static_assert(sizeof(UInt64) == 8);

// ============================
// Error Code
// ============================
enum class ErrorCode : Int32 {
    Ok = 0,
    DataError = 1,
    OutOfMemory = 2,
    CRCError = 3,
    Unsupported = 4,
    InvalidArg = 5,
    UnexpectedEnd = 6,
    OutputEof = 7,
    ReadError = 8,
    WriteError = 9,
    ProgressAbort = 10,
    Fail = 11,
    ThreadError = 12,
    ArchiveError = 16,
    NoArchive = 17,
    WrongPassword = 100,
    NotImplemented = 101,
    ClassNotAvailable = 102,
    InternalError = 103,
    AccessDenied = 104,
    FileNotFound = 105,
    DiskFull = 106,
    PasswordRequired = 107,
    VolumeMissing = 108,
};

// ============================
// Result<T>
// ============================
template <typename T>
class Result {
    std::variant<T, ErrorCode> _state;

  public:
    Result(T value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : _state(std::in_place_index<0>, std::move(value)) {}
    Result(ErrorCode error) noexcept : _state(std::in_place_index<1>, error) {}
    Result(Result&&) noexcept(std::is_nothrow_move_constructible_v<T>) = default;
    Result(const Result&) = default;
    Result& operator=(const Result&) = default;
    Result& operator=(Result&& other) noexcept(std::is_nothrow_move_constructible_v<T>) {
        if (this != &other) {
            // Preserve support for values that are move-constructible only.
            if (other.has_value()) {
                _state.template emplace<0>(std::move(other.value()));
            } else {
                _state.template emplace<1>(other.error());
            }
        }
        return *this;
    }
    bool has_value() const noexcept { return _state.index() == 0; }
    explicit operator bool() const noexcept { return has_value(); }
    T& value() noexcept { return *std::get_if<0>(&_state); }
    const T& value() const noexcept { return *std::get_if<0>(&_state); }
    T& operator*() noexcept { return value(); }
    const T& operator*() const noexcept { return value(); }
    T* operator->() noexcept { return &value(); }
    const T* operator->() const noexcept { return &value(); }
    ErrorCode error() const noexcept {
        if (has_value())
            return ErrorCode::Ok;
        const auto* error = std::get_if<1>(&_state);
        return error ? *error : ErrorCode::InternalError;
    }
    T value_or(T&& defaultVal) const { return has_value() ? value() : std::move(defaultVal); }
};

template <>
class Result<void> {
    ErrorCode _error;
    bool _hasValue;

  public:
    Result() noexcept : _error(ErrorCode::Ok), _hasValue(true) {}
    Result(ErrorCode error) noexcept : _error(error), _hasValue(false) {}
    Result(const Result&) = default;
    Result& operator=(const Result&) = default;
    bool has_value() const noexcept { return _hasValue; }
    explicit operator bool() const noexcept { return _hasValue; }
    ErrorCode error() const noexcept { return _hasValue ? ErrorCode::Ok : _error; }
};

using VoidResult = Result<void>;

inline auto fromSRes(SRes res) -> ErrorCode {
    if (res == 0)
        return ErrorCode::Ok;
    if (res >= 1 && res <= 12)
        return static_cast<ErrorCode>(res);
    return ErrorCode::Fail;
}
inline auto toSRes(ErrorCode e) -> SRes {
    return static_cast<int>(e);
}

#define Z7_TRY(expr)                       \
    do {                                   \
        auto _z7_try_result = (expr);      \
        if (!_z7_try_result.has_value())   \
            return _z7_try_result.error(); \
    } while (0)

#define Z7_TRY_VALUE(var, expr)     \
    auto _z7_try_res = (expr);      \
    if (!_z7_try_res.has_value())   \
        return _z7_try_res.error(); \
    var = std::move(_z7_try_res.value())

// ============================
// Property System
// ============================
enum class PropertyId : UInt32 {
    Path = 3,
    Name = 4,
    Extension = 5,
    IsDir = 6,
    Size = 7,
    PackedSize = 8,
    Attrib = 9,
    CTime = 10,
    ATime = 11,
    MTime = 12,
    CRC = 19,
    Method = 21,
    Block = 22,
    Comment = 23,
    HostOS = 24,
    Encrypted = 27,
    Solid = 32,
    Offset = 38,
    NumStreams = 39,
    ClusterSize = 41,
    PhySize = 54,
    BigEndian = 55
};

// Legacy C-compatible property ID aliases for handler migration
constexpr UInt32 kpidPath = 3;
constexpr UInt32 kpidSize = 7;
constexpr UInt32 kpidPackSize = 8;
constexpr UInt32 kpidIsDir = 6;
constexpr UInt32 kpidOffset = 38;
constexpr UInt32 kpidClusterSize = 41;
constexpr UInt32 kpidBigEndian = 55;
constexpr UInt32 kpidPhySize = 54;
constexpr UInt32 kpidNumStreams = 39;
constexpr UInt32 kpidMethod = 21;
constexpr UInt32 kpidPosixAttrib = 33;

struct FileTime {
    UInt32 year;
    Byte month, day, hour, minute, second;
    UInt32 nanosecond100;
};

using PropertyValue = std::variant<std::monostate, bool, UInt32, UInt64, Int32, Int64, std::string, std::wstring,
                                   FileTime, std::vector<Byte>>;

using ByteBuffer = std::vector<Byte>;
using AString = std::string;
using UString = std::wstring;
#ifdef _WIN32
using FString = std::wstring;
#else
using FString = std::string;
#endif

} // namespace lib7z

#endif // LIB7Z_TYPES_H
