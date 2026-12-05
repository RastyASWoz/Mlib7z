#include "lib7z/mlib7z.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <sys/stat.h>
#endif

namespace fs = std::filesystem;
using mlib7z::ErrorCode;

#define REQUIRE(value)                                                                              \
    do {                                                                                            \
        if (!(value))                                                                               \
            throw std::runtime_error(std::string(#value) + " at line " + std::to_string(__LINE__)); \
    } while (0)

namespace {
struct TempDirectory {
    fs::path path = fs::temp_directory_path() /
                    ("mlib7z-metadata-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { REQUIRE(fs::create_directory(path)); }
    ~TempDirectory() {
        std::error_code error;
        // Release restored read-only attributes before removing this test's files.
        for (fs::recursive_directory_iterator it(path, error), end; it != end && !error; it.increment(error)) {
            if (!it->is_symlink(error))
                fs::permissions(it->path(), fs::perms::owner_all, fs::perm_options::add, error);
        }
        fs::remove_all(path, error);
    }
};

struct Entry {
    std::string name;
    char type = '0';
    std::string target;
    unsigned mode = 0755;
    std::string data{};
};

auto makeTar(const std::vector<Entry>& entries) -> std::vector<uint8_t> {
    std::vector<uint8_t> bytes;
    for (const auto& entry : entries) {
        std::array<char, 512> header{};
        REQUIRE(entry.name.size() < 100 && entry.target.size() < 100);
        std::memcpy(header.data(), entry.name.data(), entry.name.size());
        std::snprintf(header.data() + 100, 8, "%07o", entry.mode);
        std::snprintf(header.data() + 108, 8, "%07o", 0u);
        std::snprintf(header.data() + 116, 8, "%07o", 0u);
        std::snprintf(header.data() + 124, 12, "%011llo", static_cast<unsigned long long>(entry.data.size()));
        std::snprintf(header.data() + 136, 12, "%011llo", 1700000000ull);
        std::fill_n(header.data() + 148, 8, ' ');
        header[156] = entry.type;
        std::memcpy(header.data() + 157, entry.target.data(), entry.target.size());
        std::memcpy(header.data() + 257, "ustar", 5);
        std::memcpy(header.data() + 263, "00", 2);
        unsigned sum = 0;
        for (const unsigned char byte : header)
            sum += byte;
        std::snprintf(header.data() + 148, 7, "%06o", sum);
        header[155] = ' ';
        bytes.insert(bytes.end(), header.begin(), header.end());
        bytes.insert(bytes.end(), entry.data.begin(), entry.data.end());
        bytes.resize((bytes.size() + 511) / 512 * 512, 0);
    }
    bytes.resize(bytes.size() + 1024, 0);
    return bytes;
}

auto readFile(const fs::path& path) -> std::string {
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

auto canCreateSymlinks(const fs::path& root) -> bool {
    std::error_code error;
    fs::create_symlink("probe-target", root / "probe-link", error);
#ifdef _WIN32
    if (error) {
        REQUIRE(error.value() == ERROR_PRIVILEGE_NOT_HELD || error == std::errc::permission_denied);
        std::cout << "Windows symlink privilege unavailable; checking graceful failure\n";
        return false;
    }
#else
    REQUIRE(!error);
#endif
    fs::remove(root / "probe-link");
    return true;
}

void metadataAndLinks(const fs::path& root, bool symlinks) {
    // Both hard-link dependencies and the symlink precede their regular target.
    const auto bytes = makeTar({{"tree/", '5', "", 0555},
                                {"tree/hard-chain", '1', "tree/hard"},
                                {"tree/hard", '1', "tree/file"},
                                {"tree/nested/sym", '2', "../file", 0777},
                                {"tree/file", '0', "", 0755, "executable payload"},
                                {"tree/readonly", '0', "", 0444, "read-only payload"}});
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive);
    const auto destination = root / "preserved";
    mlib7z::ExtractOptions options;
    options.preserveLinks = true;
    auto result = (*archive)->extract({}, destination, options);
    REQUIRE(result);
    REQUIRE(result->okCount == (symlinks ? 6u : 5u));
    REQUIRE(result->errCount == (symlinks ? 0u : 1u));
    if (!symlinks)
        REQUIRE(result->failedFiles == std::vector<std::string>{"tree/nested/sym"});
    REQUIRE(fs::equivalent(destination / "tree/hard", destination / "tree/file"));
    REQUIRE(fs::equivalent(destination / "tree/hard-chain", destination / "tree/file"));
    REQUIRE(fs::hard_link_count(destination / "tree/file") == 3);
    REQUIRE(readFile(destination / "tree/hard") == "executable payload");
    if (symlinks) {
        REQUIRE(fs::is_symlink(destination / "tree/nested/sym"));
        REQUIRE(fs::read_symlink(destination / "tree/nested/sym") == fs::path("../file"));
        REQUIRE(readFile(destination / "tree/nested/sym") == "executable payload");
    } else {
        REQUIRE(!fs::exists(fs::symlink_status(destination / "tree/nested/sym")));
    }
#ifdef _WIN32
    const auto attributes = GetFileAttributesW((destination / "tree/readonly").c_str());
    REQUIRE(attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY));
#else
    struct stat status{};
    REQUIRE(::stat((destination / "tree/file").c_str(), &status) == 0);
    REQUIRE((status.st_mode & 07777) == 0755);
    REQUIRE(::stat((destination / "tree").c_str(), &status) == 0);
    REQUIRE((status.st_mode & 07777) == 0555);
#endif
    const auto systemTime = std::chrono::system_clock::now() +
                            std::chrono::duration_cast<std::chrono::system_clock::duration>(
                                fs::last_write_time(destination / "tree") - fs::file_time_type::clock::now());
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(systemTime.time_since_epoch()).count();
    REQUIRE(seconds >= 1699999998 && seconds <= 1700000002);

    options.preserveLinks = false;
    options.preservePosixAttributes = false;
    REQUIRE((*archive)->extractAll(root / "disabled", options));
    REQUIRE(!fs::exists(root / "disabled/tree/hard"));
    REQUIRE(!fs::exists(fs::symlink_status(root / "disabled/tree/nested/sym")));
    REQUIRE(readFile(root / "disabled/tree/file") == "executable payload");
#ifdef _WIN32
    REQUIRE(!(GetFileAttributesW((root / "disabled/tree/readonly").c_str()) & FILE_ATTRIBUTE_READONLY));
#else
    REQUIRE((fs::status(root / "disabled/tree/readonly").permissions() & fs::perms::owner_write) != fs::perms::none);
#endif
}

void traversal(const fs::path& root) {
    unsigned number = 0;
    for (const char type : {'1', '2'}) {
        for (const std::string target :
             {"../../escaped.txt", "/escaped.txt", "C:\\escaped.txt", "\\\\server\\share\\escaped.txt"}) {
            const auto bytes = makeTar({{"nested/bad", type, target}});
            auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
            REQUIRE(archive);
            const auto destination = root / ("malicious-" + std::to_string(number++));
            REQUIRE((*archive)->extractAll(destination).error() == ErrorCode::InvalidArg);
            REQUIRE(!fs::exists(fs::symlink_status(destination / "nested/bad")));
        }
    }
    REQUIRE(!fs::exists(root / "escaped.txt"));

    // A queued directory link changes how the later '..' is interpreted.
#ifdef _WIN32
    const std::string chainTarget = "ALIAS/../escaped.txt";
#else
    const std::string chainTarget = "alias/../escaped.txt";
#endif
    const auto bytes = makeTar({{"alias", '2', "."}, {"bad", '2', chainTarget}});
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive);
    REQUIRE((*archive)->extractAll(root / "chain-escape").error() == ErrorCode::InvalidArg);
    REQUIRE(!fs::exists(fs::symlink_status(root / "chain-escape/bad")));

    const auto mixed = makeTar({{"bad", '2', "../escaped.txt"}, {"safe", '0', "", 0644, "safe"}});
    auto mixedArchive = mlib7z::Archive::openMemory(mixed.data(), mixed.size());
    REQUIRE(mixedArchive);
    mlib7z::ExtractOptions options;
    options.errorPolicy = mlib7z::ErrorPolicy::SkipAndContinue;
    const auto result = (*mixedArchive)->extract({}, root / "continue", options);
    REQUIRE(result && result->okCount == 1 && result->errCount == 1);
    REQUIRE(result->failedFiles == std::vector<std::string>{"bad"});
    REQUIRE(readFile(root / "continue/safe") == "safe");
}
} // namespace

int main() {
    try {
        TempDirectory temporary;
        metadataAndLinks(temporary.path, canCreateSymlinks(temporary.path));
        traversal(temporary.path);
        std::cout << "Metadata and link preservation passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
