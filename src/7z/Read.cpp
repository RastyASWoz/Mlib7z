#include "lib7z/mlib7z.hpp"

#include "Common.h"

#include <cstdio>
#ifdef _WIN32
    #include <fcntl.h>
    #include <io.h>
#endif

using namespace lib7z;

static std::string formatSize(UInt64 size) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%10llu", (unsigned long long)size);
    return buf;
}
static std::string formatDate(const std::optional<FileTime>& ft) {
    if (!ft)
        return "                    ";
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u", ft->year, ft->month, ft->day, ft->hour, ft->minute,
                  ft->second);
    return buf;
}
static std::string formatAttr(const archive::ArchiveItem& item) {
    std::string a;
    a += (item.isDir ? 'D' : '.');
    a += (item.encrypted ? 'E' : '.');
    a += ".....";
    return a;
}

// ====================================================================
// List
// ====================================================================
int cmdList(const Options& opts) {
    auto opened = mlib7z::Archive::open(std::filesystem::u8path(opts.archivePath), opts.password, opts.archiveType);
    if (!opened) {
        std::fprintf(stderr, "ERROR: Cannot open archive: %s\n", opts.archivePath.c_str());
        return 1;
    }
    auto& archive = opened.value();
    const size_t numItems = archive->count();
    UInt64 totalSize = 0, totalPacked = 0;
    std::printf("\n7z Listing archive: %s\n\n", opts.archivePath.c_str());
    std::printf("   Date      Time    Attr         Size   Compressed  Name\n");
    std::printf("------------------- ----- ------------ ------------  ------------\n");
    for (size_t i = 0; i < numItems; i++) {
        auto ai = archive->item(i);
        if (!ai)
            continue;
        auto& item = ai.value();
        if (item.isAltStream && !opts.alternateStreams)
            continue;
        bool match = opts.filters.empty();
        for (auto& f : opts.filters)
            if (matchesFilter(item.name, f)) {
                match = true;
                break;
            }
        if (!match)
            continue;
        std::printf("%s %s %s %s  %s\n", formatDate(item.mTime).c_str(), formatAttr(item).c_str(),
                    formatSize(item.size).c_str(), formatSize(item.packedSize).c_str(), item.name.c_str());
        totalSize += item.size;
        totalPacked += item.packedSize;
    }
    std::printf("------------------- ----- ------------ ------------  ------------\n");
    std::printf("%38s %s  %zu files\n", formatSize(totalSize).c_str(), formatSize(totalPacked).c_str(), numItems);
    return 0;
}

// ====================================================================
// Extract
// ====================================================================
int cmdExtract(const Options& opts, bool testMode, bool stripPath) {
    auto opened = mlib7z::Archive::open(std::filesystem::u8path(opts.archivePath), opts.password, opts.archiveType);
    if (!opened) {
        std::fprintf(stderr, "ERROR: Cannot open archive: %s\n", opts.archivePath.c_str());
        return 1;
    }
    auto& archive = opened.value();
    std::vector<size_t> idx;
    for (size_t i = 0; i < archive->count(); i++) {
        auto ai = archive->item(i);
        if (!ai)
            continue;
        if (ai.value().isAltStream && !opts.alternateStreams)
            continue;
        if (opts.filters.empty()) {
            idx.push_back(i);
            continue;
        }
        for (auto& f : opts.filters)
            if (matchesFilter(ai.value().name, f)) {
                idx.push_back(i);
                break;
            }
    }
    if (opts.stdoutMode && !testMode) {
#ifdef _WIN32
        if (_setmode(_fileno(stdout), _O_BINARY) == -1)
            return 2;
#endif
        std::vector<uint8_t> buffer;
        for (const auto index : idx) {
            auto result = archive->extractToMemory(index, buffer);
            if (!result) {
                std::fprintf(stderr, "Extract error: %d\n", (int)result.error());
                return 2;
            }
            if (!buffer.empty() && std::fwrite(buffer.data(), 1, buffer.size(), stdout) != buffer.size())
                return 2;
        }
        return std::fflush(stdout) ? 2 : 0;
    }
    // An empty facade selection means all items; an empty CLI match means no work.
    if (idx.empty()) {
        if (testMode)
            std::printf("Tested 0 files -- 0 OK, 0 errors\n");
        else
            std::printf("Extracted 0 files\n");
        return 0;
    }
    if (testMode) {
        auto result = archive->test(idx);
        if (!result) {
            std::fprintf(stderr, "Test error: %d\n", (int)result.error());
            return 2;
        }
        std::printf("Tested %zu files -- %zu OK, %zu errors\n", idx.size(), result->okCount, result->errCount);
        return result->errCount > 0 ? 2 : 0;
    }
    mlib7z::ExtractOptions extractOpts;
    extractOpts.stripPath = stripPath;
    extractOpts.preserveAlternateStreams = opts.alternateStreams;
    switch (opts.overwriteMode) {
    case OverwriteMode::Skip:
        extractOpts.overwritePolicy = mlib7z::OverwritePolicy::Skip;
        break;
    case OverwriteMode::RenameOutput:
        extractOpts.overwritePolicy = mlib7z::OverwritePolicy::RenameOutput;
        break;
    case OverwriteMode::RenameExisting:
        extractOpts.overwritePolicy = mlib7z::OverwritePolicy::RenameExisting;
        break;
    default:
        extractOpts.overwritePolicy = mlib7z::OverwritePolicy::Always;
        break;
    }
    auto result =
        archive->extract(idx, std::filesystem::u8path(opts.outputDir.empty() ? "." : opts.outputDir), extractOpts);
    if (!result) {
        std::fprintf(stderr, "Extract error: %d\n", (int)result.error());
        return 2;
    }
    std::printf("Extracted %zu files\n", result->okCount);
    return result->errCount > 0 ? 2 : 0;
}
