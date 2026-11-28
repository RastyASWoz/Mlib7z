#ifndef LIB7Z_ARCHIVE_VOLUMERESOLVER_H
#define LIB7Z_ARCHIVE_VOLUMERESOLVER_H

#include "lib7z/types.h"

#include <filesystem>
#include <vector>

namespace lib7z::archive {

struct VolumeResolveResult {
    std::vector<std::filesystem::path> volumes;
    bool isMultiVolume = false;
    ErrorCode status = ErrorCode::Ok;
    size_t missingVolumeIndex = 0;
    UInt64 firstVolumeOffset = 0;
    std::string missingVolumeName;
};

class SmartVolumeResolver {
  public:
    static auto resolve(const std::filesystem::path& inputPath) -> VolumeResolveResult;
    // A supplied password also permits ordering volumes with encrypted RAR5 headers.
    static auto resolve(const std::filesystem::path& inputPath, const std::string& password) -> VolumeResolveResult;
};

} // namespace lib7z::archive

#endif
