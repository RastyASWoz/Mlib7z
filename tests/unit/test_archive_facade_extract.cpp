#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace fs = std::filesystem;
static int failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            ++failures;                                                            \
        }                                                                          \
    } while (0)

class TempDirectory {
  public:
    fs::path path =
        fs::temp_directory_path() /
        ("mlib7z-facade-extract-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

    TempDirectory() {
        if (!fs::create_directory(path))
            throw std::runtime_error("Cannot create test directory");
    }
    ~TempDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

static auto readFile(const fs::path& path) -> std::vector<uint8_t> {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

static void checkTimestamp(const fs::path& path, const lib7z::FileTime& timestamp) {
    const auto ticks = lib7z::time::toNtfs(timestamp);
    CHECK(ticks.has_value());
    if (!ticks)
        return;
    const auto expected = std::chrono::system_clock::time_point(std::chrono::seconds(
        static_cast<lib7z::Int64>(*ticks / lib7z::time::kTicksPerSecond) - lib7z::time::kUnixEpochSeconds));
    const auto actual =
        std::chrono::system_clock::now() + std::chrono::duration_cast<std::chrono::system_clock::duration>(
                                               fs::last_write_time(path) - fs::file_time_type::clock::now());
    const auto delta = actual - expected;
    CHECK(delta > -std::chrono::seconds(2) && delta < std::chrono::seconds(2));
}

static void testExtraction(const fs::path& archivePath, const fs::path& root) {
    auto opened = mlib7z::Archive::open(archivePath);
    CHECK(opened.has_value());
    if (!opened)
        return;
    auto& archive = *opened.value();
    const auto items = archive.items();
    CHECK(!items.empty());
    const auto disk = root / "all";
    CHECK(archive.extractAll(disk).has_value());

    size_t fileIndex = items.size();
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& item = items[i];
        const auto path = fs::u8path(item.name);
        if (item.isDir) {
            CHECK(fs::is_directory(disk / path));
        } else {
            if (fileIndex == items.size())
                fileIndex = i;
            const auto expected = readFile(fs::path("tests/corpus/input/WIFI") / path.filename());
            CHECK(!expected.empty());
            CHECK(expected.size() == item.size);
            std::vector<uint8_t> memory{0xFF};
            CHECK(archive.extractToMemory(i, memory).has_value());
            CHECK(memory == expected);
            CHECK(readFile(disk / path) == expected);
        }
        if (item.mTime)
            checkTimestamp(disk / path, *item.mTime);
    }
    CHECK(fileIndex < items.size());
    if (fileIndex == items.size())
        return;

    auto tested = archive.test();
    CHECK(tested.has_value());
    if (tested) {
        CHECK(tested->okCount == items.size());
        CHECK(tested->errCount == 0);
    }
    tested = archive.test({fileIndex});
    CHECK(tested.has_value());
    if (tested) {
        CHECK(tested->okCount == 1);
        CHECK(tested->errCount == 0);
    }
    const auto selectedDir = root / "selected";
    auto selected = archive.extract({fileIndex}, selectedDir);
    CHECK(selected.has_value());
    if (selected) {
        CHECK(selected->okCount == 1);
        CHECK(selected->errCount == 0);
    }
    CHECK(readFile(selectedDir / fs::u8path(items[fileIndex].name)) ==
          readFile(disk / fs::u8path(items[fileIndex].name)));
    size_t selectedFiles = 0;
    for (const auto& entry : fs::recursive_directory_iterator(selectedDir))
        if (entry.is_regular_file())
            ++selectedFiles;
    CHECK(selectedFiles == 1);
    const auto counted = archive.extract({}, root / "counted");
    CHECK(counted.has_value());
    if (counted) {
        CHECK(counted->okCount == items.size());
        CHECK(counted->errCount == 0);
    }
    CHECK(archive.test({archive.count()}).error() == mlib7z::ErrorCode::InvalidArg);
    CHECK(archive.extract({archive.count()}, root / "invalid-selection").error() == mlib7z::ErrorCode::InvalidArg);
    CHECK(!fs::exists(root / "invalid-selection"));

    const auto relative = fs::u8path(items[fileIndex].name);
    const auto original = disk / relative;
    const auto expected = readFile(fs::path("tests/corpus/input/WIFI") / relative.filename());
    const std::vector<uint8_t> sentinel{'k', 'e', 'e', 'p'};
    {
        std::ofstream file(original, std::ios::binary | std::ios::trunc);
        file << "keep";
        CHECK(file.good());
    }
    const auto modified = fs::last_write_time(original);
    mlib7z::ExtractOptions options;
    options.overwritePolicy = mlib7z::OverwritePolicy::Skip;
    CHECK(archive.extractAll(disk, options).has_value());
    CHECK(readFile(original) == sentinel);
    CHECK(fs::last_write_time(original) == modified);
    CHECK(archive.extractItem(fileIndex, original, options).has_value());
    CHECK(readFile(original) == sentinel);

    options.overwritePolicy = mlib7z::OverwritePolicy::RenameOutput;
    CHECK(archive.extractAll(disk, options).has_value());
    CHECK(readFile(original) == sentinel);
    const auto renamed =
        original.parent_path() / fs::u8path(original.stem().u8string() + "_1" + original.extension().u8string());
    CHECK(readFile(renamed) == expected);
    CHECK(archive.extractItem(fileIndex, original, options).has_value());
    const auto renamedAgain =
        original.parent_path() / fs::u8path(original.stem().u8string() + "_2" + original.extension().u8string());
    CHECK(readFile(renamedAgain) == expected);

    CHECK(archive.extractItem(fileIndex, original).has_value());
    CHECK(readFile(original) == expected);
    options = {};
    options.preserveTimestamps = false;
    const auto single = root / "single" / "nested" / "output.bin";
    CHECK(archive.extractItem(fileIndex, single, options).has_value());
    CHECK(readFile(single) == expected);
    const auto recent = fs::file_time_type::clock::now() - fs::last_write_time(single);
    CHECK(recent > -std::chrono::seconds(5) && recent < std::chrono::seconds(5));

    options.stripPath = true;
    const auto flat = root / "flat";
    CHECK(archive.extractAll(flat, options).has_value());
    for (const auto& item : items) {
        if (!item.isDir) {
            const auto path = fs::u8path(item.name);
            CHECK(readFile(flat / path.filename()) == readFile(fs::path("tests/corpus/input/WIFI") / path.filename()));
        }
    }
    for (const auto& entry : fs::directory_iterator(flat))
        CHECK(!entry.is_directory());

    auto memory = sentinel;
    CHECK(archive.extractToMemory(archive.count(), memory).error() == mlib7z::ErrorCode::InvalidArg);
    CHECK(memory == sentinel);
    CHECK(archive.extractItem(archive.count(), root / "invalid").error() == mlib7z::ErrorCode::InvalidArg);
    CHECK(!fs::exists(root / "invalid"));
}

static void testUnsafePath(const fs::path& root) {
    auto bytes = readFile("tests/corpus/archives/test_zip.zip");
    const std::string original = "input/WIFI/mtkwecx.cat";
    size_t replacements = 0;
    // Change both ZIP filename fields, keeping their encoded lengths and payload intact.
    for (auto it = bytes.begin();;) {
        it = std::search(it, bytes.end(), original.begin(), original.end());
        if (it == bytes.end())
            break;
        it[0] = '.';
        it[1] = '.';
        it[2] = '\\';
        it += static_cast<std::ptrdiff_t>(original.size());
        ++replacements;
    }
    CHECK(replacements == 2);
    auto opened = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    CHECK(opened.has_value());
    if (!opened)
        return;
    auto& archive = *opened.value();
    CHECK(archive.extractAll(root / "unsafe").error() == mlib7z::ErrorCode::InvalidArg);
    mlib7z::ExtractOptions options;
    options.stripPath = true;
    CHECK(archive.extractAll(root / "unsafe-flat", options).error() == mlib7z::ErrorCode::InvalidArg);
    CHECK(!fs::exists(root / "ut"));
}

static void testSplitArchive(const fs::path& root) {
    const auto bytes = readFile("tests/corpus/archives/test_7z.7z");
    CHECK(bytes.size() > 8);
    if (bytes.size() <= 8)
        return;
    // Split the signature across volumes so detection must use the logical stream.
    const auto first = root / "split.7z.001";
    {
        std::ofstream part(first, std::ios::binary);
        part.write(reinterpret_cast<const char*>(bytes.data()), 4);
        CHECK(part.good());
    }
    {
        std::ofstream part(root / "split.7z.002", std::ios::binary);
        part.write(reinterpret_cast<const char*>(bytes.data() + 4), static_cast<std::streamsize>(bytes.size() - 4));
        CHECK(part.good());
    }
    auto opened = mlib7z::Archive::open(first);
    CHECK(opened.has_value());
    if (!opened)
        return;
    CHECK(opened.value()->formatName() == "7z");
    auto result = opened.value()->test();
    CHECK(result.has_value());
    if (result) {
        CHECK(result->okCount == opened.value()->count());
        CHECK(result->errCount == 0);
    }
}

int main() {
    try {
        const TempDirectory temporary;
        testExtraction("tests/corpus/archives/test_zip.zip", temporary.path / "zip");
        testExtraction("tests/corpus/archives/test_7z.7z", temporary.path / "7z");
        testUnsafePath(temporary.path);
        testSplitArchive(temporary.path);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        ++failures;
    }
    std::printf("test_archive_facade_extract: %d failures\n", failures);
    return failures ? 1 : 0;
}
