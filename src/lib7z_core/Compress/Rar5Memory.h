#pragma once
#include "lib7z/types.h"
#include <algorithm>

namespace lib7z::codec::rar {
constexpr SizeT kRar5MaxFilterSize = SizeT{1} << 22;
inline auto rar5DictionaryCapacity(SizeT distanceLimit, UInt64 expected, bool keep) -> SizeT {
    const SizeT minimum = 2 * kRar5MaxFilterSize;
    SizeT capacity = std::max(distanceLimit, minimum);
    if (!keep) {
        SizeT rounded = minimum;
        // Stop at capacity to avoid overflow on very large expected sizes.
        while (rounded < expected && rounded < capacity) rounded <<= 1;
        capacity = std::min(capacity, rounded);
    }
    return capacity;
}
} // namespace lib7z::codec::rar
