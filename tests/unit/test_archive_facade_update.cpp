#include "lib7z/mlib7z.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#ifdef _WIN32
    #include <windows.h>
#endif

namespace fs = std::filesystem;
using namespace mlib7z;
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
        ("mlib7z-facade-update-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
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

static void noWorkspaces(const fs::path& root) {
    for (const auto& entry : fs::directory_iterator(root))
        REQUIRE(entry.path().filename().u8string().find(".mlib7z-update-") != 0);
}

static void verify(const fs::path& archive, const Contents& expected, const std::set<std::string>& directories = {},
                   const std::string& password = "") {
    auto opened = Archive::open(archive, password);
    REQUIRE(opened);
    REQUIRE(opened.value()->count() == expected.size() + directories.size());
    for (size_t i = 0; i < opened.value()->count(); ++i) {
        auto item = opened.value()->item(i);
        REQUIRE(item);
        if (item->isDir) {
            auto name = item->name;
            while (!name.empty() && name.back() == '/')
                name.pop_back();
            REQUIRE(directories.count(name));
            continue;
        }
        REQUIRE(expected.count(item->name));
        std::vector<uint8_t> bytes;
        REQUIRE(opened.value()->extractToMemory(i, bytes));
        REQUIRE(std::string(bytes.begin(), bytes.end()) == expected.at(item->name));
    }
}

static void testFormat(const fs::path& root, const fs::path& source, const std::string& format) {
    const auto archive = root / ("update." + format);
    CreateOptions options;
    options.baseDir = source;
    REQUIRE(Archive::create(archive, std::vector<fs::path>{source / "first.txt", source / "nested"}, options));
    Contents expected{{"first.txt", "first"}, {"nested/keep.txt", "keep"}, {"nested/remove.txt", "remove"}};
    verify(archive, expected);

    REQUIRE(Archive::addFiles(archive, {{source / "incoming.txt", "added.txt"},
                                        {source / "incoming.txt", "first.txt"},
                                        {source / "empty-dir", "empty-dir"}}));
    expected["added.txt"] = expected["first.txt"] = "incoming";
    verify(archive, expected, {"empty-dir"});

    REQUIRE(Archive::removeFiles(archive, {"nested/rem?ve.*"}));
    expected.erase("nested/remove.txt");
    verify(archive, expected, {"empty-dir"});

    REQUIRE(Archive::renameFiles(
        archive, {{"added.txt", "renamed.txt"}, {"nested", "renamed-dir"}, {"empty-dir", "renamed-empty"}}));
    expected.erase("added.txt");
    expected["renamed.txt"] = "incoming";
    expected.erase("nested/keep.txt");
    expected["renamed-dir/keep.txt"] = "keep";
    verify(archive, expected, {"renamed-empty"});
    noWorkspaces(root);

    const auto before = readFile(archive);
    {
        ArchiveTransaction transaction(archive);
        REQUIRE(!transaction.rename("first.txt", "../escape.txt"));
        REQUIRE(!transaction.commit());
        REQUIRE(readFile(archive) == before);
        noWorkspaces(root);
    }
    {
        ArchiveTransaction transaction(archive);
        REQUIRE(transaction.rename("first.txt", "renamed.txt"));
        auto result = transaction.commit();
        REQUIRE(!result && result.error() == ErrorCode::InvalidArg);
        REQUIRE(readFile(archive) == before);
        noWorkspaces(root); // Cleanup has completed even while the transaction lives.
    }
    {
        ArchiveTransaction transaction(archive);
        REQUIRE(transaction.addFile(source / "missing.txt"));
        auto result = transaction.commit();
        REQUIRE(!result && result.error() == ErrorCode::FileNotFound);
        REQUIRE(readFile(archive) == before);
        noWorkspaces(root);
    }
#ifdef _WIN32
    {
        // Allow reads, but deny the final replacement after staging succeeds.
        struct HeldFile {
            HANDLE handle;
            ~HeldFile() {
                if (handle != INVALID_HANDLE_VALUE)
                    CloseHandle(handle);
            }
        } held{CreateFileW(archive.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr)};
        REQUIRE(held.handle != INVALID_HANDLE_VALUE);
        ArchiveTransaction transaction(archive);
        REQUIRE(transaction.remove("renamed.txt"));
        auto result = transaction.commit();
        REQUIRE(!result && result.error() == ErrorCode::WriteError);
        REQUIRE(readFile(archive) == before);
        noWorkspaces(root);
    }
#endif
    {
        ArchiveTransaction transaction(archive);
        REQUIRE(transaction.remove("*"));
        ArchiveTransaction moved(std::move(transaction));
        REQUIRE(!transaction.commit());
        ArchiveTransaction assigned(root / "unused.zip");
        assigned = std::move(moved);
        assigned.abort();
        REQUIRE(!assigned.commit());
        REQUIRE(readFile(archive) == before);
    }
    {
        ArchiveTransaction uncommitted(archive);
        REQUIRE(uncommitted.remove("*"));
    }
    REQUIRE(readFile(archive) == before);
    REQUIRE(Archive::removeFiles(archive, {"renamed-dir", "renamed-empty"}));
    expected.erase("renamed-dir/keep.txt");
    verify(archive, expected);
    REQUIRE(Archive::removeFiles(archive, {"*"}));
    verify(archive, {});
    noWorkspaces(root);
}

static void testOptions(const fs::path& root, const fs::path& source) {
    for (const auto* format : {"7Z", "Zip"}) {
        const auto archive = root / (std::string("encrypted-") + format + ".bin");
        CreateOptions options;
        options.format = format;
        options.password = "transaction-password";
        options.compressionLevel = 0;
        options.method = "Copy";
        if (options.format == "7Z") {
            options.headerEncryption = true;
            options.solid = false;
        } else
            options.encryptionMethod = "ZipCrypto";
        REQUIRE(Archive::addFiles(archive, {{source / "first.txt", ""}}, options));
        options.headerEncryption.reset(); // Preserve existing encrypted 7z metadata by default.
        REQUIRE(Archive::renameFiles(archive, {{"first.txt", "renamed.txt"}}, options));
        verify(archive, {{"renamed.txt", "first"}}, {}, options.password);
        if (options.format == "7Z") {
            auto locked = Archive::openLocked(archive, options.format);
            REQUIRE(locked && locked.value()->isHeaderEncrypted());
        }
        const auto before = readFile(archive);
        options.password = "wrong-password";
        if (options.format == "7Z") {
            REQUIRE(!Archive::removeFiles(archive, {"*"}, options));
            REQUIRE(readFile(archive) == before);
        } else {
            // Raw ZIP updates do not authenticate or decode retained ciphertext.
            options.password.clear();
            options.encryptionMethod.reset();
            REQUIRE(Archive::renameFiles(archive, {{"renamed.txt", "raw-kept.txt"}}, options));
            verify(archive, {{"raw-kept.txt", "first"}}, {}, "transaction-password");
        }
        const auto unchanged = readFile(archive);
        options.compressionLevel = 10;
        auto invalid = Archive::addFiles(archive, {{source / "first.txt", ""}}, options);
        REQUIRE(!invalid && invalid.error() == ErrorCode::InvalidArg);
        REQUIRE(readFile(archive) == unchanged);
    }
    for (const auto* extension : {"gz", "bz2", "xz"}) {
        const auto archive = root / (std::string("first.txt.") + extension);
        REQUIRE(Archive::addFiles(archive, {{source / "first.txt", ""}}));
        REQUIRE(Archive::addFiles(archive, {{source / "incoming.txt", "first.txt"}}));
        verify(archive, {{"first.txt", "incoming"}});
        const auto before = readFile(archive);
        REQUIRE(!Archive::addFiles(archive, {{source / "first.txt", "second.txt"}}));
        REQUIRE(readFile(archive) == before);
    }
    noWorkspaces(root);
}

int main() {
    try {
        TempDirectory temporary;
        const auto source = temporary.path / "source";
        fs::create_directories(source / "nested");
        fs::create_directory(source / "empty-dir");
        writeFile(source / "first.txt", "first");
        writeFile(source / "nested/keep.txt", "keep");
        writeFile(source / "nested/remove.txt", "remove");
        writeFile(source / "incoming.txt", "incoming");
        for (const auto* format : {"7z", "zip", "tar"})
            testFormat(temporary.path, source, format);
        testOptions(temporary.path, source);
        std::puts("ArchiveTransaction: updates, atomic preservation and RAII cleanup passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
