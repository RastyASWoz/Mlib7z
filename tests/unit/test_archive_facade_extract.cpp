#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/ConcatenatedStream.h"
#include "lib7z/io/SubStream.h"
#include "../../src/lib7z_core/Archive/ParallelExtract.h"
#ifdef MLIB7Z_ENABLE_UNRAR
#include "../../src/lib7z_core/Compress/Rar5Memory.h"
#endif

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
            const auto expected = readFile(fs::path("tests/corpus/input/sample") / path.filename());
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
    const auto expected = readFile(fs::path("tests/corpus/input/sample") / relative.filename());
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
            CHECK(readFile(flat / path.filename()) == readFile(fs::path("tests/corpus/input/sample") / path.filename()));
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
    const std::string original = "input/sample/config.ini";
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

#ifdef MLIB7Z_ENABLE_UNRAR
static void testConcurrentRar(const fs::path& root) {
    for (const char* fixture : {"rar5-m5.rar", "rar5-blake2sp.rar", "rar5-blake-encrypted.rar"}) {
        const auto path = fs::path("tests/fixtures/rar") / fixture;
        auto archive = mlib7z::Archive::open(path, u8"\u5BC6\u94A5\U0001F600-rar");
        CHECK(archive);
        if (!archive) continue;
        const auto output = root / fixture;
        mlib7z::ExtractOptions options;
        uint64_t processed = 0;
        options.onProgress = [&](const mlib7z::ProgressInfo& info) {
            CHECK(info.totalBytesProcessed >= processed);
            CHECK(info.currentItemBytes <= info.currentItemTotalBytes);
            processed = info.totalBytesProcessed;
            return true;
        };
        CHECK((*archive)->extractAll(output, options));
        uint64_t expected = 0;
        for (size_t index = 0; index < (*archive)->count(); ++index) {
            const auto item = (*archive)->item(index);
            CHECK(item);
            if (!item || item->isDir) continue;
            expected += item->size;
            std::vector<uint8_t> bytes;
            CHECK((*archive)->extractToMemory(index, bytes));
            CHECK(readFile(output / fs::u8path(item->name)) == bytes);
        }
        CHECK(processed == expected);
    }
}

#endif

static void testLargeStreamingZip(const fs::path& root) {
    const auto input = root / "large-input";
    CHECK(fs::create_directory(input));
    std::vector<uint8_t> payload((17u << 20) + 13);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(i * 37 + i / 251);
    std::vector<fs::path> files{input / "first.bin", input / "second.bin"};
    for (const auto& file : files) {
        std::ofstream stream(file, std::ios::binary);
        stream.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
        CHECK(stream.good());
    }
    for (const char* encryption : {"", "ZipCrypto", "AES256"}) {
        mlib7z::CreateOptions create;
        create.format = "zip";
        create.method = "Deflate";
        create.compressionLevel = 1;
        if (*encryption) { create.password = "stream-test"; create.encryptionMethod = encryption; }
        const auto path = root / (std::string("large-") + encryption + ".zip");
        CHECK(mlib7z::Archive::create(path, files, create));
        auto archive = mlib7z::Archive::open(path, create.password);
        CHECK(archive);
        if (!archive) continue;
        const auto output = root / (std::string("large-out-") + encryption);
        mlib7z::ExtractOptions options;
        uint64_t processed = 0;
        options.onProgress = [&](const mlib7z::ProgressInfo& info) {
            CHECK(info.totalBytesProcessed >= processed);
            processed = info.totalBytesProcessed;
            return true;
        };
        CHECK((*archive)->extractAll(output, options));
        CHECK(processed == 2 * payload.size());
        for (const auto& file : files) CHECK(readFile(output / file.filename()) == payload);
        options.onProgress = [](const mlib7z::ProgressInfo& info) { return info.totalBytesProcessed < (1u << 20); };
        const auto aborted = root / (std::string("large-abort-") + encryption);
        CHECK((*archive)->extractAll(aborted, options).error() == mlib7z::ErrorCode::ProgressAbort);
        for (const auto& file : files) CHECK(!fs::exists(aborted / file.filename()));
        if (std::string(encryption) == "AES256") {
            auto bytes = readFile(path);
            auto le16 = [&](size_t offset) { return size_t(bytes[offset]) | (size_t(bytes[offset + 1]) << 8); };
            const size_t mac = 30 + le16(26) + le16(28) + static_cast<size_t>((*archive)->item(0)->packedSize) - 1;
            CHECK(mac < bytes.size());
            if (mac < bytes.size()) {
                bytes[mac] ^= 1;
                auto corrupt = mlib7z::Archive::openMemory(bytes.data(), bytes.size(), create.password);
                CHECK(corrupt);
                if (corrupt) {
                    CHECK((*corrupt)->extractAll(root / "bad-mac").error() == mlib7z::ErrorCode::WrongPassword);
                    CHECK(!fs::exists(root / "bad-mac" / files.front().filename()));
                }
            }
        }
    }
}

static void testIndependentInputs(const fs::path& root) {
    using namespace lib7z;
    const auto path = root / "clone-input.bin";
    { std::ofstream file(path, std::ios::binary); file << "0123456789abcdef"; }
    io::FileInStream original;
    CHECK(original.open(path.u8string().c_str()));
    CHECK(original.seek(9, io::SeekOrigin::Set));
    auto copy = archive::independentExtractReader(original);
    CHECK(copy);
    if (!copy) return;
    Byte bytes[8]{};
    CHECK(copy->readExact(bytes, 2)); CHECK(bytes[0] == '0');
    CHECK(copy->readAt(8, bytes, 2).value() == 2); CHECK(bytes[0] == '8');
    CHECK(copy->readAt(10, bytes, 2).value() == 2); CHECK(bytes[0] == 'a');
    CHECK(copy->readExact(bytes, 2)); CHECK(bytes[0] == '2');
    CHECK(original.readExact(bytes, 2)); CHECK(bytes[0] == '9');
    io::ConcatenatedReader volumes;
    CHECK(volumes.append(io::cloneReader(original)));
    CHECK(volumes.append(io::cloneReader(original)));
    auto joined = io::cloneReader(volumes);
    CHECK(joined);
    if (joined) {
        CHECK(joined->seek(14, io::SeekOrigin::Set));
        CHECK(joined->readExact(bytes, 4));
        CHECK(std::string((char*)bytes, 4) == "ef01");
    }
    io::OffsetSubStream offset(io::cloneReader(original), 4);
    auto shifted = io::cloneReader(offset);
    CHECK(shifted);
    if (shifted) { CHECK(shifted->readExact(bytes, 2)); CHECK(bytes[0] == '4'); }
    const std::vector<Byte> data{'x', 'y', 'z'};
    io::MemoryReader memory(data);
    auto view = io::cloneReader(memory);
    CHECK(view);
    if (view) { CHECK(view->readExact(bytes, 2)); CHECK(bytes[0] == 'x'); }
    class CustomReader : public io::MemoryReader {
      public:
        explicit CustomReader(const std::vector<Byte>& bytes) : MemoryReader(bytes) { io::unregisterReaderClone(*this); }
    } custom(data);
    CHECK(!io::cloneReader(custom));
    io::MemoryReader copied(memory);
    CHECK(io::cloneReader(copied));
    io::ConcatenatedReader moved(std::move(volumes));
    CHECK(io::cloneReader(moved));
    // The same address must not retain a destroyed reader's factory.
    auto transient = std::make_unique<io::MemoryReader>(data);
    io::unregisterReaderClone(*transient);
    CHECK(!io::cloneReader(*transient));
    io::registerReaderClone(*transient);
    CHECK(io::cloneReader(*transient));
#ifdef MLIB7Z_ENABLE_UNRAR
    using codec::rar::rar5DictionaryCapacity;
    CHECK(rar5DictionaryCapacity(32u << 20, 5u << 20, false) == (8u << 20));
    CHECK(rar5DictionaryCapacity(32u << 20, 9u << 20, false) == (16u << 20));
    CHECK(rar5DictionaryCapacity(32u << 20, 5u << 20, true) == (32u << 20));
    CHECK(rar5DictionaryCapacity(1u << 20, 0, false) == (8u << 20));
#endif

}

int main() {
    try {
        const TempDirectory temporary;
        testIndependentInputs(temporary.path);
        testExtraction("tests/corpus/archives/test_zip.zip", temporary.path / "zip");
        testExtraction("tests/corpus/archives/test_7z.7z", temporary.path / "7z");
        testUnsafePath(temporary.path);
        testSplitArchive(temporary.path);
#ifdef MLIB7Z_ENABLE_UNRAR
        testConcurrentRar(temporary.path);
#endif
        testLargeStreamingZip(temporary.path);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        ++failures;
    }
    std::printf("test_archive_facade_extract: %d failures\n", failures);
    return failures ? 1 : 0;
}
