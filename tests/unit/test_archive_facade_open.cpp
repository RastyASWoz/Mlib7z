// test_archive_facade_open.cpp — Verify modern mlib7z::Archive open and listing facade

#include "lib7z/mlib7z.hpp"

#include <cstdio>
#include <fstream>
#include <vector>

static int failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            ++failures;                                                            \
        }                                                                          \
    } while (0)

static auto readEntireFile(const std::filesystem::path& path) -> std::vector<uint8_t> {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file)
        return {};
    auto size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> buffer(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char*>(buffer.data()), size))
        return {};
    return buffer;
}

int main() {
    // 1. Verify opening real archive files
    const std::filesystem::path test7z = "tests/corpus/archives/test_7z.7z";
    const std::filesystem::path testZip = "tests/corpus/archives/test_zip.zip";
    const std::filesystem::path testTar = "tests/corpus/archives/test_tar.tar";

    // 7z
    {
        auto arcRes = mlib7z::Archive::open(test7z);
        CHECK(arcRes.has_value());
        if (arcRes) {
            auto& arc = arcRes.value();
            CHECK(arc->formatName() == "7z");
            CHECK(arc->count() > 0);
            auto items = arc->items();
            CHECK(items.size() == arc->count());
            auto item0 = arc->item(0);
            CHECK(item0.has_value());
            CHECK(!item0.value().name.empty());
        }
    }

    // Zip
    {
        auto arcRes = mlib7z::Archive::open(testZip);
        CHECK(arcRes.has_value());
        if (arcRes) {
            auto& arc = arcRes.value();
            CHECK(arc->formatName() == "Zip");
            CHECK(arc->count() > 0);
            auto items = arc->items();
            CHECK(items.size() == arc->count());
        }
    }

    // Tar
    {
        auto arcRes = mlib7z::Archive::open(testTar);
        CHECK(arcRes.has_value());
        if (arcRes) {
            auto& arc = arcRes.value();
            CHECK(arc->formatName() == "Tar");
            CHECK(arc->count() > 0);
            auto items = arc->items();
            CHECK(items.size() == arc->count());
        }
    }

    // 2. Verify openMemory
    {
        auto zipBytes = readEntireFile(testZip);
        CHECK(!zipBytes.empty());
        auto arcMemRes = mlib7z::Archive::openMemory(zipBytes.data(), zipBytes.size());
        CHECK(arcMemRes.has_value());
        if (arcMemRes) {
            auto& arc = arcMemRes.value();
            CHECK(arc->formatName() == "Zip");
            CHECK(arc->count() > 0);
        }
    }

    // Explicit format hints override detection and match registered names without case sensitivity.
    {
        auto hinted = mlib7z::Archive::open(testZip, "", "zIp");
        CHECK(hinted.has_value());
        if (hinted) {
            CHECK(hinted.value()->formatName() == "Zip");
            auto* reader = hinted.value()->rawReader();
            CHECK(reader != nullptr);
            if (reader)
                CHECK(reader->numItems() == hinted.value()->count());
        }
        CHECK(!mlib7z::Archive::open(testZip, "", "7z"));
        CHECK(mlib7z::Archive::open(testZip, "", "unknown-format").error() == mlib7z::ErrorCode::Unsupported);
    }

    // 3. Error handling
    {
        // Non-existent file
        auto badFileRes = mlib7z::Archive::open("tests/does_not_exist_xyz.7z");
        CHECK(!badFileRes.has_value());
        CHECK(badFileRes.error() == mlib7z::ErrorCode::FileNotFound);

        // Corrupted / non-archive memory
        const uint8_t garbage[] = "this is definitely not a compressed archive header";
        auto badMemRes = mlib7z::Archive::openMemory(garbage, sizeof(garbage));
        CHECK(!badMemRes.has_value());
        CHECK(badMemRes.error() == mlib7z::ErrorCode::NoArchive);

        // Null pointer
        auto nullMemRes = mlib7z::Archive::openMemory(nullptr, 100);
        CHECK(!nullMemRes.has_value());
        CHECK(nullMemRes.error() == mlib7z::ErrorCode::InvalidArg);
    }

    std::printf("test_archive_facade_open: %d failures\n", failures);
    return failures ? 1 : 0;
}
