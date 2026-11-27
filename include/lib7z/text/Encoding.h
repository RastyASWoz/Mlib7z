#ifndef LIB7Z_TEXT_ENCODING_H
#define LIB7Z_TEXT_ENCODING_H

#include "lib7z/types.h"

namespace lib7z::text {

// Charset aliases are case-insensitive. Invalid byte sequences return DataError.
// Legacy code pages use Win32 on Windows and iconv on POSIX platforms.
auto convertToUtf8(const std::string& rawBytes, const std::string& charset) -> Result<std::string>;
auto convertToGbk(const std::string& utf8) -> Result<std::string>;

} // namespace lib7z::text

#endif
