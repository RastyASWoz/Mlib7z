#ifndef LIB7Z_RAR5_FILTERS_H
#define LIB7Z_RAR5_FILTERS_H

#include "lib7z/Types.h"

namespace lib7z::codec {

// Filter types for RAR5
enum { FILTER_DELTA = 0, FILTER_E8 = 1, FILTER_E8E9 = 2, FILTER_ARM = 3 };

// Apply a single RAR5 filter
// Returns true if successful, false if unsupported
bool applyRar5Filter(unsigned filterType, Byte* data, SizeT size, UInt64 filePos, unsigned channels, Byte* output);

} // namespace lib7z::codec

#endif // LIB7Z_RAR5_FILTERS_H
