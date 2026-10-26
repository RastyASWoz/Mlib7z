#ifndef LIB7Z_TIME_FILETIME_H
#define LIB7Z_TIME_FILETIME_H
#include "lib7z/types.h"

#include <ctime>
#include <optional>
#include <utility>
#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
#endif

namespace lib7z::time {
constexpr UInt64 kTicksPerSecond = 10000000;
constexpr Int64 kUnixEpochSeconds = 11644473600LL;

inline auto fromNtfs(UInt64 ticks) -> std::optional<FileTime> {
#ifdef _WIN32
    FILETIME input{(DWORD)ticks, (DWORD)(ticks >> 32)};
    SYSTEMTIME output{};
    if (!FileTimeToSystemTime(&input, &output))
        return {};
    return FileTime{output.wYear,
                    (Byte)output.wMonth,
                    (Byte)output.wDay,
                    (Byte)output.wHour,
                    (Byte)output.wMinute,
                    (Byte)output.wSecond,
                    (UInt32)(ticks % kTicksPerSecond)};
#else
    std::time_t value = (std::time_t)((Int64)(ticks / kTicksPerSecond) - kUnixEpochSeconds);
    std::tm output{};
    if (!gmtime_r(&value, &output))
        return {};
    return FileTime{(UInt32)(output.tm_year + 1900),
                    (Byte)(output.tm_mon + 1),
                    (Byte)output.tm_mday,
                    (Byte)output.tm_hour,
                    (Byte)output.tm_min,
                    (Byte)output.tm_sec,
                    (UInt32)(ticks % kTicksPerSecond)};
#endif
}

inline auto toNtfs(const FileTime& value) -> std::optional<UInt64> {
#ifdef _WIN32
    SYSTEMTIME input{};
    input.wYear = (WORD)value.year;
    input.wMonth = value.month;
    input.wDay = value.day;
    input.wHour = value.hour;
    input.wMinute = value.minute;
    input.wSecond = value.second;
    FILETIME output{};
    if (!SystemTimeToFileTime(&input, &output))
        return {};
    return ((UInt64)output.dwHighDateTime << 32 | output.dwLowDateTime) + value.nanosecond100;
#else
    std::tm input{};
    input.tm_year = (int)value.year - 1900;
    input.tm_mon = value.month - 1;
    input.tm_mday = value.day;
    input.tm_hour = value.hour;
    input.tm_min = value.minute;
    input.tm_sec = value.second;
    std::time_t result = timegm(&input);
    if ((Int64)result < -kUnixEpochSeconds)
        return {};
    return (UInt64)((Int64)result + kUnixEpochSeconds) * kTicksPerSecond + value.nanosecond100;
#endif
}

inline auto fromDos(UInt16 date, UInt16 clock) -> std::optional<FileTime> {
    if (!(date & 31) || !((date >> 5) & 15))
        return {};
#ifdef _WIN32
    FILETIME local{}, utc{};
    if (!DosDateTimeToFileTime(date, clock, &local) || !LocalFileTimeToFileTime(&local, &utc))
        return {};
    return fromNtfs((UInt64)utc.dwHighDateTime << 32 | utc.dwLowDateTime);
#else
    std::tm value{};
    value.tm_year = (date >> 9) + 80;
    value.tm_mon = ((date >> 5) & 15) - 1;
    value.tm_mday = date & 31;
    value.tm_hour = clock >> 11;
    value.tm_min = (clock >> 5) & 63;
    value.tm_sec = (clock & 31) * 2;
    value.tm_isdst = -1;
    auto seconds = std::mktime(&value);
    if (seconds == -1)
        return {};
    return fromNtfs((UInt64)((Int64)seconds + kUnixEpochSeconds) * kTicksPerSecond);
#endif
}

inline auto toDos(const FileTime& value) -> std::pair<UInt16, UInt16> {
    auto ticks = toNtfs(value);
    if (!ticks)
        return {};
#ifdef _WIN32
    FILETIME utc{(DWORD)*ticks, (DWORD)(*ticks >> 32)}, local{};
    WORD date = 0, clock = 0;
    if (!FileTimeToLocalFileTime(&utc, &local) || !FileTimeToDosDateTime(&local, &date, &clock))
        return {};
    return {date, clock};
#else
    std::time_t seconds = (std::time_t)((Int64)(*ticks / kTicksPerSecond) - kUnixEpochSeconds);
    std::tm output{};
    if (!localtime_r(&seconds, &output) || output.tm_year < 80 || output.tm_year > 207)
        return {};
    return {(UInt16)(((output.tm_year - 80) << 9) | ((output.tm_mon + 1) << 5) | output.tm_mday),
            (UInt16)((output.tm_hour << 11) | (output.tm_min << 5) | (output.tm_sec / 2))};
#endif
}
} // namespace lib7z::time
#endif
