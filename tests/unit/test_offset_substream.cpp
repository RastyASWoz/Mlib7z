#include "lib7z/core/FormatDetector.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/SubStream.h"
#include "lib7z/mlib7z.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>

using namespace lib7z;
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
    fs::path path = fs::temp_directory_path() /
                    ("mlib7z-offset-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() {
        if (!fs::create_directory(path))
            throw std::runtime_error("Cannot create test directory");
    }
    ~TempDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

static auto readFile(const fs::path& path) -> std::vector<Byte> {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

static void writeFile(const fs::path& path, const std::vector<Byte>& data) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    CHECK(file.good());
}

static void testStream() {
    const std::vector<Byte> data = {90, 91, 92, 10, 11, 12, 13, 14};
    auto parent = std::make_unique<io::MemoryReader>(data);
    CHECK(parent->seek(7, io::SeekOrigin::Set).has_value());
    io::OffsetSubStream stream(std::move(parent), 3);
    CHECK(stream.baseOffset() == 3);
    CHECK(stream.size().value() == 5);
    Byte buffer[16]{};
    CHECK(stream.read(buffer, 2).value() == 2);
    CHECK(buffer[0] == 10 && buffer[1] == 11);
    CHECK(stream.seek(1, io::SeekOrigin::Set).value() == 1);
    CHECK(stream.read(buffer, 1).value() == 1 && buffer[0] == 11);
    CHECK(stream.seek(1, io::SeekOrigin::Cur).value() == 3);
    CHECK(stream.read(buffer, 1).value() == 1 && buffer[0] == 13);
    CHECK(stream.seek(-2, io::SeekOrigin::Cur).value() == 2);
    CHECK(stream.readAt(0, buffer, 1).value() == 1 && buffer[0] == 10);
    CHECK(stream.seek(0, io::SeekOrigin::Cur).value() == 2);
    CHECK(stream.seek(-1, io::SeekOrigin::End).value() == 4);
    CHECK(stream.read(buffer, sizeof(buffer)).value() == 1 && buffer[0] == 14);
    CHECK(stream.read(buffer, 1).value() == 0);
    CHECK(stream.seek(2, io::SeekOrigin::End).value() == 7);
    CHECK(stream.read(buffer, sizeof(buffer)).value() == 0);
    CHECK(stream.seek(-1, io::SeekOrigin::Set).error() == ErrorCode::InvalidArg);
    CHECK(stream.seek(-8, io::SeekOrigin::Cur).error() == ErrorCode::InvalidArg);
    CHECK(stream.seek(-6, io::SeekOrigin::End).error() == ErrorCode::InvalidArg);
    CHECK(stream.seek(0, io::SeekOrigin::Cur).value() == 7);
    CHECK(stream.seek(std::numeric_limits<Int64>::min(), io::SeekOrigin::Cur).error() == ErrorCode::InvalidArg);
    CHECK(stream.seek(std::numeric_limits<Int64>::max(), io::SeekOrigin::Set).has_value());
    CHECK(stream.seek(1, io::SeekOrigin::Cur).error() == ErrorCode::InvalidArg);
    CHECK(stream.read(buffer, 1).value() == 0);
    CHECK(stream.seek(0, io::SeekOrigin::Set).value() == 0);
    CHECK(stream.read(nullptr, 0).value() == 0);
    CHECK(stream.read(buffer, sizeof(buffer)).value() == 5);
    CHECK(std::memcmp(buffer, data.data() + 3, 5) == 0);

    for (const UInt64 offset : {UInt64{0}, UInt64{8}, UInt64{9}, std::numeric_limits<UInt64>::max()}) {
        io::OffsetSubStream view(std::make_unique<io::MemoryReader>(data), offset);
        const UInt64 expected = offset < data.size() ? data.size() - offset : 0;
        CHECK(view.size().value() == expected);
        CHECK(view.seek(0, io::SeekOrigin::End).value() == expected);
        CHECK(view.read(buffer, 1).value() == 0);
    }

    class ShortReader : public io::MemoryReader {
      public:
        using io::MemoryReader::MemoryReader;
        auto read(Byte* out, SizeT count) -> Result<SizeT> override {
            return io::MemoryReader::read(out, std::min(count, SizeT{1}));
        }
    };
    io::OffsetSubStream shortStream(std::make_unique<ShortReader>(data), 3);
    CHECK(shortStream.readExact(buffer, 5).has_value());
    CHECK(std::memcmp(buffer, data.data() + 3, 5) == 0);

    class ErrorReader : public io::MemoryReader {
      public:
        bool failSize = false;
        using io::MemoryReader::MemoryReader;
        auto size() -> Result<UInt64> override {
            if (failSize)
                return ErrorCode::ReadError;
            return io::MemoryReader::size();
        }
        auto read(Byte*, SizeT) -> Result<SizeT> override { return ErrorCode::ReadError; }
    };
    auto failing = std::make_unique<ErrorReader>(data);
    auto* failingPtr = failing.get();
    io::OffsetSubStream errorStream(std::move(failing), 3);
    CHECK(errorStream.read(buffer, 1).error() == ErrorCode::ReadError);
    CHECK(errorStream.seek(0, io::SeekOrigin::Cur).value() == 0);
    failingPtr->failSize = true;
    CHECK(errorStream.size().error() == ErrorCode::ReadError);
    CHECK(errorStream.seek(0, io::SeekOrigin::End).error() == ErrorCode::ReadError);
}

static void checkDetection(const std::vector<Byte>& data, const std::string& format, UInt64 offset,
                           const std::string& hint = "") {
    io::MemoryReader reader(data);
    CHECK(reader.seek(1, io::SeekOrigin::Set).has_value());
    const auto detected = core::FormatDetector::detectEx(&reader, hint);
    CHECK(detected.format == format);
    CHECK(detected.baseOffset == offset);
    CHECK(core::FormatDetector::detect(&reader, hint) == format);
    CHECK(reader.seek(0, io::SeekOrigin::Cur).value() == std::min(SizeT{1}, data.size()));
}

static void checkArchive(mlib7z::Archive& archive, const std::string& format) {
    CHECK(archive.formatName() == format);
    const auto items = archive.items();
    CHECK(!items.empty() && items.size() == archive.count());
    SizeT files = 0;
    for (SizeT index = 0; index < items.size(); ++index) {
        if (items[index].isDir)
            continue;
        ++files;
        const auto expected = readFile(fs::path("tests/corpus/input/sample") / fs::u8path(items[index].name).filename());
        CHECK(!expected.empty() && expected.size() == items[index].size);
        std::vector<Byte> actual;
        CHECK(archive.extractToMemory(index, actual).has_value());
        CHECK(actual == expected);
    }
    CHECK(files > 0);
}

static void testCamouflage(const fs::path& directory, const std::string& format, const fs::path& source,
                           const std::string& extension) {
    const auto archiveBytes = readFile(source);
    CHECK(archiveBytes.size() >= 32);
    if (archiveBytes.size() < 32)
        return;
    checkDetection(archiveBytes, format, 0, ".wrong");

    // The valid 7z header crosses a scan chunk boundary. Earlier candidates
    // have respectively a bad start-header CRC and an unsupported version.
    std::vector<Byte> disguised(format == "7z" ? 65533 : 512, 0xA5);
    std::memcpy(disguised.data(),
                "\0\0\0\x18"
                "ftypmp42",
                12);
    if (format == "7z") {
        std::copy_n(archiveBytes.data(), 32, disguised.data() + 32);
        disguised[32 + 8] ^= 1;
        std::copy_n(archiveBytes.data(), 32, disguised.data() + 96);
        disguised[96 + 6] = 1;
        checkDetection(disguised, "", 0);
    } else {
        // EOCD arithmetic must choose the real archive over a decoy in the prefix.
        std::memcpy(disguised.data() + 32, "PK\x03\x04", 4);
    }
    const UInt64 baseOffset = disguised.size();
    disguised.insert(disguised.end(), archiveBytes.begin(), archiveBytes.end());
    checkDetection(disguised, format, baseOffset, format == "7z" ? ".zip" : ".7z");

    const auto path = directory / (format + extension);
    writeFile(path, disguised);
    auto opened = mlib7z::Archive::open(path);
    CHECK(opened.has_value());
    if (opened) {
        checkArchive(*opened.value(), format);
        const auto output = directory / (format + "-extracted");
        CHECK(opened.value()->extractAll(output).has_value());
        for (const auto& item : opened.value()->items()) {
            if (item.isDir)
                continue;
            CHECK(readFile(output / fs::u8path(item.name)) ==
                  readFile(fs::path("tests/corpus/input/sample") / fs::u8path(item.name).filename()));
        }
    }
    auto memory = mlib7z::Archive::openMemory(disguised.data(), disguised.size());
    CHECK(memory.has_value());
    if (memory)
        checkArchive(*memory.value(), format);
    auto hinted = mlib7z::Archive::open(path, "", format);
    CHECK(hinted.has_value());
    if (hinted)
        checkArchive(*hinted.value(), format);

    if (format == "Zip") {
        auto get32 = [](const Byte* data) {
            return UInt32(data[0]) | UInt32(data[1]) << 8 | UInt32(data[2]) << 16 | UInt32(data[3]) << 24;
        };
        auto put32 = [](Byte* data, UInt32 value) {
            for (unsigned i = 0; i < 4; ++i)
                data[i] = static_cast<Byte>(value >> (i * 8));
        };
        const auto end = disguised.size() - 22;
        const auto central = baseOffset + get32(disguised.data() + end + 16);
        auto physical = disguised;
        put32(physical.data() + end + 16, static_cast<UInt32>(central));
        for (SizeT at = static_cast<SizeT>(central); at < end;) {
            put32(physical.data() + at + 42, get32(physical.data() + at + 42) + static_cast<UInt32>(baseOffset));
            const auto* entry = physical.data() + at;
            at += 46 + (entry[28] | entry[29] << 8) + (entry[30] | entry[31] << 8) + (entry[32] | entry[33] << 8);
        }
        physical.resize(physical.size() + 17425, 0xA5);
        checkDetection(physical, "Zip", 0);
        auto physicalArchive = mlib7z::Archive::openMemory(physical.data(), physical.size());
        CHECK(physicalArchive.has_value());
        if (physicalArchive)
            checkArchive(*physicalArchive.value(), format);

        for (SizeT trailing : {SizeT{17425}, SizeT{128 * 1024}}) {
            auto appended = disguised;
            appended.resize(appended.size() + trailing, 0xA5);
            // A later empty EOCD must not hide a directory backed by local entries.
            std::fill_n(appended.data() + appended.size() - 22, 22, Byte{0});
            std::memcpy(appended.data() + appended.size() - 22, "PK\x05\x06", 4);
            checkDetection(appended, "Zip", baseOffset);
            auto openedTail = mlib7z::Archive::openMemory(appended.data(), appended.size());
            CHECK(openedTail.has_value());
            if (openedTail)
                checkArchive(*openedTail.value(), format);

            appended[baseOffset] ^= 1;
            appended[appended.size() - 22] ^= 1;
            checkDetection(appended, "", 0);
            CHECK(!mlib7z::Archive::openMemory(appended.data(), appended.size()));
        }
        disguised[central] ^= 1;
        checkDetection(disguised, "", 0);
        CHECK(!mlib7z::Archive::openMemory(disguised.data(), disguised.size()));
    }

    const auto renamed = directory / (format + (format == "7z" ? ".zip" : ".7z"));
    writeFile(renamed, archiveBytes);
    auto wrongExtension = mlib7z::Archive::open(renamed);
    CHECK(wrongExtension.has_value());
    if (wrongExtension)
        checkArchive(*wrongExtension.value(), format);
}

int main() {
    testStream();
    CHECK(core::FormatDetector::detectEx(nullptr).format.empty());
    checkDetection({0xFF, 0xD8, 0xFF, 0xE0, 'P', 'K', 3, 4}, "", 0, ".dat");
    TempDirectory directory;
    testCamouflage(directory.path, "7z", "tests/corpus/archives/test_7z.7z", ".mp4");
    testCamouflage(directory.path, "Zip", "tests/corpus/archives/test_zip.zip", ".dat");
    std::printf("OffsetSubStream and camouflage: %d failures\n", failures);
    return failures ? 1 : 0;
}
