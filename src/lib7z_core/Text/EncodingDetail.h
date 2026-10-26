#ifndef LIB7Z_TEXT_ENCODING_DETAIL_H
#define LIB7Z_TEXT_ENCODING_DETAIL_H

#include "lib7z/text/Encoding.h"

namespace lib7z::text::detail {

auto iconvCharset(UInt32 codePage) -> std::string;

// Return zero on success or an errno value on failure, updating the buffers
// exactly as iconv does. Null input pointers request the final state flush.
using IconvStep = int (*)(void* context, const char** input, size_t* inputLeft, char** output, size_t* outputLeft);

// Shared by the native POSIX adapter and platform-independent unit tests.
auto runIconvConversion(const std::string& rawBytes, void* context, IconvStep step, size_t initialOutputSize = 64)
    -> Result<std::string>;

} // namespace lib7z::text::detail

#endif
