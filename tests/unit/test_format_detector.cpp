#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/FormatDetector.h"
#include "lib7z/io/MemoryStream.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace lib7z;

static int failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            ++failures;                                                            \
        }                                                                          \
    } while (0)

static void checkFormat(const std::vector<Byte>& data, const std::string& expected, const std::string& hint = "") {
    io::MemoryReader reader(data);
    auto position = reader.seek(data.empty() ? 0 : 1, io::SeekOrigin::Set);
    CHECK(position);
    CHECK(core::FormatDetector::detect(&reader, hint) == expected);
    auto after = reader.seek(0, io::SeekOrigin::Cur);
    CHECK(after && position && after.value() == position.value());
    if (!expected.empty()) {
#ifndef MLIB7Z_ENABLE_UNRAR
        if (expected == "Rar") {
            CHECK(!core::ArchiveRegistry::instance().findByName(expected));
            return;
        }
#endif
#ifndef MLIB7Z_ENABLE_EXTENDED_FORMATS
        if (expected == "Zstd") {
            CHECK(!core::ArchiveRegistry::instance().findByName(expected));
            return;
        }
#endif
        CHECK(core::ArchiveRegistry::instance().findByName(expected));
    }
}

int main() {
    const std::vector<Byte> sevenZip = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};
    checkFormat(sevenZip, "7z", ".zip");
    checkFormat({'P', 'K', 0x03, 0x04}, "Zip");
    checkFormat({0x1F, 0x8B}, "GZip");
    checkFormat({'B', 'Z', 'h'}, "BZip2");
    checkFormat({0xFD, '7', 'z', 'X', 'Z', 0x00}, "XZ");
    checkFormat({'R', 'a', 'r', '!', 0x1A, 0x07}, "Rar");
    checkFormat({0x28, 0xB5, 0x2F, 0xFD}, "Zstd");

    std::vector<Byte> tar(512, 0);
    std::memcpy(tar.data() + 257, "ustar", 5);
    checkFormat(tar, "Tar");

    std::vector<Byte> emptyZip(22, 0);
    std::memcpy(emptyZip.data(), "PK\x05\x06", 4);
    checkFormat(emptyZip, "Zip");

    // EOCD must be found in the tail, beyond the header probe.
    std::vector<Byte> stubZip(4096, 0);
    stubZip.insert(stubZip.end(), emptyZip.begin(), emptyZip.end());
    const char comment[] = "archive comment";
    stubZip[4096 + 20] = sizeof(comment) - 1;
    stubZip.insert(stubZip.end(), comment, comment + sizeof(comment) - 1);
    checkFormat(stubZip, "Zip", "tar");

    const std::vector<Byte> unknown = {'n', 'o', 't', ' ', 'a', 'n', ' ', 'a', 'r', 'c'};
    checkFormat({}, "");
    checkFormat(unknown, "");
    checkFormat({0x37, 0x7A, 0xBC}, "");
    checkFormat({'P', 'K', 0x05, 0x06}, "");
    emptyZip[20] = 1; // The claimed comment is missing.
    checkFormat(emptyZip, "");
    CHECK(core::FormatDetector::detect(nullptr).empty());

    for (const auto& hint : std::vector<std::pair<std::string, std::string>>{{"7z", "7z"},
                                                                             {".ZIP", "Zip"},
                                                                             {"tar", "Tar"},
                                                                             {"tgz", "GZip"},
                                                                             {"bz2", "BZip2"},
                                                                             {"xz", "XZ"},
#ifdef MLIB7Z_ENABLE_UNRAR
                                                                             {"rar", "Rar"},
#endif
#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
                                                                             {"zst", "Zstd"},
#endif
    })
        checkFormat(unknown, hint.second, hint.first);
    checkFormat(unknown, "", "unknown");

    // RandomAccessReader permits short reads, including during tail scanning.
    class ShortReader : public io::MemoryReader {
      public:
        using io::MemoryReader::MemoryReader;
        auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
            return io::MemoryReader::read(buffer, std::min(size, SizeT{2}));
        }
    } shortReader(stubZip);
    CHECK(core::FormatDetector::detect(&shortReader) == "Zip");

    std::printf("FormatDetector: %d failures\n", failures);
    return failures ? 1 : 0;
}
