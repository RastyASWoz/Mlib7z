#pragma once

#include "lib7z/types.h"

#include <string_view>

namespace lib7z::archive {

inline auto tarNameSplit(std::string_view name) -> SizeT {
    if (name.size() <= 100)
        return std::string_view::npos;
    const auto slash = name.substr(0, 155).rfind('/');
    return slash != std::string_view::npos && slash != 0 && name.size() - slash - 1 <= 100 ? slash
                                                                                           : std::string_view::npos;
}

inline auto tarNeedsLongName(std::string_view name) -> bool {
    return name.size() > 100 && tarNameSplit(name) == std::string_view::npos;
}

inline auto tarPadding(UInt64 size) -> SizeT {
    return static_cast<SizeT>((512 - (size & 511)) & 511);
}

inline auto tarEntrySize(std::string_view name, UInt64 size) -> UInt64 {
    const auto nameSize = name.size();
    return 512 + size + tarPadding(size) + (tarNeedsLongName(name) ? 512 + nameSize + tarPadding(nameSize) : 0);
}

} // namespace lib7z::archive
