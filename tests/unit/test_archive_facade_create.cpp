#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"
#ifdef MLIB7Z_TEST_FFI
    #include "lib7z/ffi/lib7z.h"
#endif

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <stdexcept>

namespace fs = std::filesystem;
using mlib7z::Archive;
using mlib7z::CreateOptions;
using mlib7z::ErrorCode;
using Contents = std::map<std::string, std::string>;

#define REQUIRE(value)                                                                              \
    do {                                                                                            \
        if (!(value))                                                                               \
            throw std::runtime_error(std::string(#value) + " at line " + std::to_string(__LINE__)); \
    } while (0)

class TempDirectory {
  public:
    fs::path path =
        fs::temp_directory_path() /
        ("mlib7z-facade-create-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { REQUIRE(fs::create_directory(path)); }
    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

static void writeFile(const fs::path& path, const std::string& data) {
    std::ofstream file(path, std::ios::binary);
    file.write(data.data(), static_cast<std::streamsize>(data.size()));
    REQUIRE(file.good());
}

static auto readFile(const fs::path& path) -> std::string {
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file.good());
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

static void verify(const fs::path& archivePath, const fs::path& destination, const Contents& expected,
                   const std::string& password = "") {
    auto opened = Archive::open(archivePath, password);
    REQUIRE(opened);
    REQUIRE(opened.value()->count() == expected.size());
    for (const auto& item : opened.value()->items()) {
        REQUIRE(expected.count(item.name) == 1);
        REQUIRE(item.name.find('\\') == std::string::npos);
        REQUIRE(item.name.find("../") != 0 && item.name.find("./") != 0);
        REQUIRE(!item.isDir);
    }
    REQUIRE(opened.value()->extractAll(destination));
    size_t files = 0;
    for (const auto& entry : fs::recursive_directory_iterator(destination))
        if (entry.is_regular_file())
            ++files;
    REQUIRE(files == expected.size());
    for (const auto& entry : expected)
        REQUIRE(readFile(destination / fs::u8path(entry.first)) == entry.second);
}

static void noTemporaryFiles(const fs::path& directory) {
    for (const auto& entry : fs::directory_iterator(directory))
        REQUIRE(entry.path().filename().u8string().find(".mlib7z-create-") != 0);
}

static void testCpp(const fs::path& root, const fs::path& source, const Contents& contents) {
    Contents rooted;
    for (const auto& entry : contents)
        rooted.emplace("source/" + entry.first, entry.second);
    for (const auto* extension : {"7z", "ZIP", "tar"}) {
        const auto archive = root / (std::string("directory.") + extension);
        CreateOptions options;
        options.compressionLevel = 6;
        if (std::string(extension) == "7z") {
            options.method = "LZMA2";
            options.solid = true;
        }
        REQUIRE(Archive::create(archive, source / ".", options));
        verify(archive, root / (std::string("out-") + extension), rooted);
    }

    // All six formats round-trip through the public facade. Stream formats
    // recover their single filename from the archive path when none is stored.
    const auto single = source / "first.txt";
    for (const auto* extension : {"gz", "bz2", "xz", "tgz"}) {
        const auto archive = root / (std::string("first.txt.") + extension);
        REQUIRE(Archive::create(archive, single));
        const std::string expectedName = std::string(extension) == "tgz" ? "first.txt.tar" : "first.txt";
        verify(archive, root / (std::string("out-") + extension), {{expectedName, contents.at("first.txt")}});
    }

    // Multi-volume split creation (.001, .002, ...)
    {
        CreateOptions splitOpts;
        splitOpts.compressionLevel = 0;
        splitOpts.method = "Copy";
        splitOpts.solid = false;
        splitOpts.baseDir = source;
        splitOpts.volumeSize = 1500;
        const auto splitBase = root / "split.7z";
        REQUIRE(Archive::create(splitBase, std::vector<fs::path>{source}, splitOpts));
        const auto part1 = root / "split.7z.001";
        REQUIRE(fs::exists(part1));
        REQUIRE(fs::exists(root / "split.7z.002"));
        auto openedSplit = Archive::open(part1);
        REQUIRE(openedSplit);
        REQUIRE(openedSplit.value()->volumeCount() >= 2);
        verify(part1, root / "out-split", contents);
    }

    CreateOptions options;
    options.format = "7Z"; // Overrides an unrelated destination extension.
    options.compressionLevel = 9;
    options.method = "Copy";
    options.solid = false;
    options.password = "facade-password";
    options.headerEncryption = true;
    options.baseDir = source;
    const auto encrypted = root / "encrypted.bin";
    REQUIRE(Archive::create(encrypted, std::vector<fs::path>{source}, options));
    auto locked = Archive::openLocked(encrypted);
    REQUIRE(locked && locked.value()->isHeaderEncrypted());
    REQUIRE(locked.value()->count() == 0);
    REQUIRE(!Archive::open(encrypted, "wrong-password"));
    verify(encrypted, root / "out-encrypted", contents, options.password);
    auto timestamped = Archive::open(encrypted, options.password);
    REQUIRE(timestamped);
    for (const auto& item : timestamped.value()->items()) {
        REQUIRE(item.mTime.has_value());
        const auto delta = fs::last_write_time(root / "out-encrypted" / fs::u8path(item.name)) -
                           fs::last_write_time(source / fs::u8path(item.name));
        REQUIRE(delta > -std::chrono::seconds(2) && delta < std::chrono::seconds(2));
    }

    for (const auto* encryption : {"AES256", "ZipCrypto"}) {
        options = CreateOptions{};
        options.format = "zIp";
        options.compressionLevel = 0;
        options.method = "Copy";
        options.password = "zip-password";
        options.encryptionMethod = encryption;
        options.baseDir = source;
        const auto archive = root / (std::string(encryption) + ".zip");
        REQUIRE(Archive::create(archive, std::vector<fs::path>{single, source / "nested"}, options));
        verify(archive, root / (std::string("out-") + encryption), contents, options.password);
    }

    // Multiple inputs retain each input's root by default; leading parent
    // components in a baseDir-relative name never enter the archive.
    REQUIRE(Archive::create(root / "batch.tar", std::vector<fs::path>{single, source / "nested"}));
    verify(root / "batch.tar", root / "out-batch", contents);
    options = CreateOptions{};
    options.baseDir = source / "nested";
    REQUIRE(Archive::create(root / "relative.tar", single, options));
    verify(root / "relative.tar", root / "out-relative", {{"first.txt", contents.at("first.txt")}});

    // An existing destination inside the source is excluded on both creations.
    const auto self = source / "self.zip";
    writeFile(self, "previous destination");
    REQUIRE(Archive::create(self, source));
    REQUIRE(Archive::create(self, source));
    verify(self, root / "out-self", rooted);
    fs::remove(self);
    noTemporaryFiles(source);

    const auto sentinel = root / "unchanged.gz";
    writeFile(sentinel, "keep existing destination");
    auto failed = Archive::create(sentinel, source); // GZip rejects multiple files after temp creation.
    REQUIRE(!failed && failed.error() == ErrorCode::InvalidArg);
    REQUIRE(readFile(sentinel) == "keep existing destination");
    const auto blocked = root / "blocked.zip";
    REQUIRE(fs::create_directory(blocked));
    writeFile(blocked / "keep.txt", "keep directory");
    failed = Archive::create(blocked, single); // Fails during final replacement.
    REQUIRE(!failed && failed.error() == ErrorCode::WriteError);
    REQUIRE(readFile(blocked / "keep.txt") == "keep directory");
    noTemporaryFiles(root);

    const auto empty = root / "empty";
    REQUIRE(fs::create_directory(empty));
    failed = Archive::create(root / "empty.zip", empty);
    REQUIRE(!failed && failed.error() == ErrorCode::InvalidArg);
    REQUIRE(!fs::exists(root / "empty.zip"));
    failed = Archive::create(root / "unknown.ext", single);
    REQUIRE(!failed && failed.error() == ErrorCode::Unsupported);
    options = CreateOptions{};
    options.format = "unknown";
    failed = Archive::create(root / "unknown.zip", single, options);
    REQUIRE(!failed && failed.error() == ErrorCode::Unsupported);
    options = CreateOptions{};
    options.compressionLevel = 10;
    failed = Archive::create(root / "invalid.zip", single, options);
    REQUIRE(!failed && failed.error() == ErrorCode::InvalidArg);
    failed = Archive::create(root / "missing.zip", root / "missing.txt");
    REQUIRE(!failed && failed.error() == ErrorCode::FileNotFound);
}

#ifdef MLIB7Z_TEST_FFI
static void testC(const fs::path& root, const fs::path& source, const Contents& contents) {
    const auto first = (source / "first.txt").u8string();
    const auto nested = (source / "nested").u8string();
    const char* paths[] = {first.c_str(), nested.c_str()};
    const auto batch = root / "c-batch.zip";
    REQUIRE(mlib7z_create_archive(batch.u8string().c_str(), paths, 2, "c-password") == LIB7Z_OK);
    verify(batch, root / "out-c-batch", contents, "c-password");
    const auto directory = root / "c-directory.7z";
    REQUIRE(mlib7z_create_archive_from_directory(directory.u8string().c_str(), source.u8string().c_str(),
                                                 "c-password") == LIB7Z_OK);
    Contents rooted;
    for (const auto& entry : contents)
        rooted.emplace("source/" + entry.first, entry.second);
    verify(directory, root / "out-c-directory", rooted, "c-password");
    const auto plain = root / "c-plain.tar";
    REQUIRE(mlib7z_create_archive(plain.u8string().c_str(), paths, 2, nullptr) == LIB7Z_OK);
    verify(plain, root / "out-c-plain", contents);
    REQUIRE(mlib7z_create_archive(nullptr, paths, 2, nullptr) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive(batch.u8string().c_str(), nullptr, 2, nullptr) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive(batch.u8string().c_str(), paths, 0, nullptr) == LIB7Z_ERR_INVALID_ARG);
    const char* invalid[] = {nullptr};
    REQUIRE(mlib7z_create_archive(batch.u8string().c_str(), invalid, 1, nullptr) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive_from_directory(nullptr, source.u8string().c_str(), nullptr) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive_from_directory(directory.u8string().c_str(), nullptr, nullptr) ==
            LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive_from_directory(directory.u8string().c_str(), first.c_str(), nullptr) ==
            LIB7Z_ERR_INVALID_ARG);
    const auto unknown = (root / "c-unknown.ext").u8string();
    REQUIRE(mlib7z_create_archive(unknown.c_str(), paths, 2, nullptr) == LIB7Z_ERR_UNSUPPORTED);
    noTemporaryFiles(root);
}
#endif

int main() {
    try {
        TempDirectory temporary;
        const auto source = temporary.path / "source";
        fs::create_directories(source / "nested");
        const Contents contents{{"first.txt", std::string(4096, 'A') + "\nfacade create\n"},
                                {"nested/second.bin", std::string("binary\0payload\xff", 15)},
                                {"nested/empty.txt", ""}};
        for (const auto& entry : contents)
            writeFile(source / fs::u8path(entry.first), entry.second);
        testCpp(temporary.path, source, contents);
#ifdef MLIB7Z_TEST_FFI
        testC(temporary.path, source, contents);
#endif
        std::puts("Archive::create: six formats, options, directory round-trips, atomic output and C ABI passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
