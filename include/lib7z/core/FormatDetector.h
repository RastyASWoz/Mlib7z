#ifndef LIB7Z_CORE_FORMATDETECTOR_H
#define LIB7Z_CORE_FORMATDETECTOR_H

#include "lib7z/types.h"

#include <string>
#include <optional>
#include <vector>

namespace lib7z::io {
class RandomAccessReader;
}

namespace lib7z::core {

auto peOverlayOffset(io::RandomAccessReader& reader, UInt64 fileSize) -> std::optional<UInt64>;
auto findEmbeddedRarOffset(io::RandomAccessReader& reader, UInt64 maxScanBytes = UInt64{4} << 20)
    -> std::optional<UInt64>;

struct DetectionResult {
    std::string format;
    UInt64 baseOffset = 0;
};

class FormatDetector {
  public:
    static auto detectCandidates(io::RandomAccessReader* reader, const std::string& hintExtension = "")
        -> std::vector<DetectionResult>;
    // Also locates prefixed 7z, ZIP and RAR archives (up to 64 MiB).
    static auto detectEx(io::RandomAccessReader* reader, const std::string& hintExtension = "") -> DetectionResult;

    // Detect 7z, Zip, Tar, GZip, BZip2, XZ, Rar or Zstd using registry names.
    // Content takes priority over hintExtension (with or without a leading dot).
    // Preserves the reader position. Returns empty for null readers, I/O errors
    // or an unknown format with no matching extension hint.
    static auto detect(io::RandomAccessReader* reader, const std::string& hintExtension = "") -> std::string;
};

} // namespace lib7z::core

#endif // LIB7Z_CORE_FORMATDETECTOR_H
