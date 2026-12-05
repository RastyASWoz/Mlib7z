#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/mlib7z.hpp"
#ifdef MLIB7Z_TEST_FFI
    #include "lib7z/ffi/lib7z.h"
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <type_traits>

namespace fs = std::filesystem;
using namespace lib7z;

#define REQUIRE(value)                                                                              \
    do {                                                                                            \
        if (!(value))                                                                               \
            throw std::runtime_error(std::string(#value) + " at line " + std::to_string(__LINE__)); \
    } while (0)

namespace {
class TempDirectory {
  public:
    fs::path path =
        fs::temp_directory_path() /
        ("mlib7z-resilience-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { REQUIRE(fs::create_directory(path)); }
    ~TempDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

auto readFile(const fs::path& path) -> std::string {
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

struct Entry {
    std::string name;
    std::string data = "payload";
    bool directory = false;
};

class Inputs : public archive::IArchiveUpdateCallback {
    const std::vector<Entry>& _entries;

  public:
    explicit Inputs(const std::vector<Entry>& entries) : _entries(entries) {}
    auto getUpdateItemInfo(UInt32, Int32* data, Int32* props, UInt32* old) -> VoidResult override {
        *data = *props = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getStream(UInt32 index, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        const auto& entry = _entries.at(index);
        input->reset();
        if (!entry.directory)
            *input =
                std::make_unique<io::MemoryReader>(reinterpret_cast<const Byte*>(entry.data.data()), entry.data.size());
        return {};
    }
    auto getArchiveName(UInt32 index, std::string* name) -> VoidResult override {
        *name = _entries.at(index).name;
        return {};
    }
};

class Sink : public io::SequentialWriter {
    std::vector<Byte>& _bytes;

  public:
    explicit Sink(std::vector<Byte>& bytes) : _bytes(bytes) {}
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        _bytes.insert(_bytes.end(), data, data + size);
        return size;
    }
};

auto makeArchive(const std::vector<Entry>& entries, const std::string& format = "Zip") -> std::vector<Byte> {
    auto writer = core::ArchiveRegistry::instance().createWriter(format);
    REQUIRE(writer);
    if (format == "Zip" || format == "7z") {
        const std::string names[]{"method", "solid"};
        const PropertyValue values[]{std::string("Copy"), false};
        REQUIRE(writer->setProperties(names, values, format == "7z" ? 2u : 1u));
    }
    Inputs inputs(entries);
    std::vector<Byte> bytes;
    REQUIRE(writer->updateItems(std::make_unique<Sink>(bytes), static_cast<UInt32>(entries.size()), &inputs));
    return bytes;
}

void preallocation(const fs::path& root) {
    const auto path = root / "preallocated.bin";
    io::FileWriter writer;
    REQUIRE(writer.preallocate(1024).error() == ErrorCode::InvalidArg);
    REQUIRE(writer.createAlways(path.u8string().c_str()));
    const UInt64 length = 16ull * 1024 * 1024 + 1;
    // Move the pointer first; preallocation must always rewind it to byte zero.
    const Byte sentinel = 0xFF;
    REQUIRE(writer.writeFull(&sentinel, 1));
    REQUIRE(writer.preallocate(length));
    REQUIRE(fs::file_size(path) == length);
    std::vector<Byte> data(static_cast<size_t>(length));
    for (size_t i = 0; i < data.size(); ++i)
        data[i] = static_cast<Byte>(i * 37u);
    REQUIRE(writer.writeFull(data.data(), 65537));
    REQUIRE(writer.writeFull(data.data() + 65537, data.size() - 65537));
    writer.close();
    REQUIRE(readFile(path) == std::string(reinterpret_cast<const char*>(data.data()), data.size()));

    io::FileOutStream stream;
    REQUIRE(stream.createAlways(path.u8string().c_str()));
    REQUIRE(stream.preallocate(4096));
    REQUIRE(stream.writeExact(data.data(), 31));
    REQUIRE(stream.flush());
    stream.close();
    REQUIRE(readFile(path) == std::string(reinterpret_cast<const char*>(data.data()), 31));

    // Exercise DiskExtractCallback's >16 MiB allocation branch end to end.
    const std::string payload(reinterpret_cast<const char*>(data.data()), data.size());
    const auto bytes = makeArchive({{"large.bin", payload}});
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive);
    REQUIRE((*archive)->extractAll(root / "large"));
    REQUIRE(readFile(root / "large/large.bin") == payload);
}

void topology() {
    struct Case {
        std::vector<Entry> entries;
        size_t roots;
        std::string folder;
    };
    const std::vector<Case> cases{
        {{{"test/1.txt"}, {"test/2.txt"}}, 1, "test"},      {{{"1.txt"}, {"2.txt"}, {"sub/3.txt"}}, 3, ""},
        {{{"test", "", true}, {"test/1.txt"}}, 1, "test"},  {{{"test.txt"}}, 1, ""},
        {{{"/test/1.txt/"}, {"\\test\\2.txt"}}, 1, "test"}, {{}, 0, ""}};
    for (const auto& test : cases) {
        const auto bytes = makeArchive(test.entries);
        auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
        REQUIRE(archive);
        REQUIRE((*archive)->rootItemCount() == test.roots);
        REQUIRE((*archive)->hasSingleRootFolder() == !test.folder.empty());
        REQUIRE((*archive)->rootFolderName() == test.folder);
#ifdef MLIB7Z_TEST_FFI
        mlib7z_archive_t handle = nullptr;
        REQUIRE(mlib7z_open_memory(bytes.data(), bytes.size(), nullptr, &handle) == LIB7Z_OK);
        const std::unique_ptr<mlib7z_archive_s, decltype(&mlib7z_close)> guard(handle, mlib7z_close);
        size_t roots = 99;
        int single = -1;
        REQUIRE(mlib7z_root_item_count(handle, &roots) == LIB7Z_OK && roots == test.roots);
        REQUIRE(mlib7z_has_single_root_folder(handle, &single) == LIB7Z_OK);
        REQUIRE(single == (test.folder.empty() ? 0 : 1));
        size_t length = 0;
        REQUIRE(mlib7z_root_folder_name(handle, nullptr, &length) == LIB7Z_OK);
        REQUIRE(length == test.folder.size() + 1);
        std::vector<char> buffer(length, '#');
        auto capacity = length - 1;
        REQUIRE(mlib7z_root_folder_name(handle, buffer.data(), &capacity) == LIB7Z_ERR_FAIL);
        REQUIRE(capacity == length && buffer[0] == '#');
        REQUIRE(mlib7z_root_folder_name(handle, buffer.data(), &length) == LIB7Z_OK);
        REQUIRE(std::string(buffer.data()) == test.folder);
        REQUIRE(mlib7z_root_item_count(handle, nullptr) == LIB7Z_ERR_INVALID_ARG);
        REQUIRE(mlib7z_has_single_root_folder(handle, nullptr) == LIB7Z_ERR_INVALID_ARG);
        REQUIRE(mlib7z_root_folder_name(handle, nullptr, nullptr) == LIB7Z_ERR_INVALID_ARG);
#endif
    }
}

void lockedTopology(const fs::path& fixture) {
    auto archive = mlib7z::Archive::openLocked(fixture);
    REQUIRE(archive && (*archive)->isHeaderEncrypted());
    REQUIRE((*archive)->rootItemCount() == 0);
    REQUIRE(!(*archive)->hasSingleRootFolder());
    REQUIRE((*archive)->rootFolderName().empty());
#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    REQUIRE(mlib7z_open_file(fixture.u8string().c_str(), nullptr, &handle) == LIB7Z_ERR_PASSWORD_REQUIRED);
    const std::unique_ptr<mlib7z_archive_s, decltype(&mlib7z_close)> guard(handle, mlib7z_close);
    size_t count = 1;
    int single = 1;
    size_t length = 0;
    REQUIRE(mlib7z_root_item_count(handle, &count) == LIB7Z_ERR_PASSWORD_REQUIRED && count == 0);
    REQUIRE(mlib7z_has_single_root_folder(handle, &single) == LIB7Z_ERR_PASSWORD_REQUIRED && single == 0);
    REQUIRE(mlib7z_root_folder_name(handle, nullptr, &length) == LIB7Z_ERR_PASSWORD_REQUIRED);
    REQUIRE(mlib7z_unlock(handle, "secret") == LIB7Z_OK);
    REQUIRE(mlib7z_root_item_count(handle, &count) == LIB7Z_OK && count > 0);
#endif
    REQUIRE((*archive)->unlock("secret"));
    REQUIRE((*archive)->rootItemCount() > 0);
}

void pathErrors(const fs::path& root) {
    const auto bytes = makeArchive({{"first.txt"}, {"../bad.txt"}, {"last.txt"}});
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive);
    REQUIRE((*archive)->extract({}, root / "abort").error() == ErrorCode::InvalidArg);
    REQUIRE(!fs::exists(root / "abort/last.txt"));
    mlib7z::ExtractOptions options;
    options.errorPolicy = mlib7z::ErrorPolicy::SkipAndContinue;
    const auto result = (*archive)->extract({}, root / "skip", options);
    REQUIRE(result && result->okCount == 2 && result->errCount == 1);
    REQUIRE(result->failedFiles == std::vector<std::string>{"../bad.txt"});
    REQUIRE(readFile(root / "skip/last.txt") == "payload");
    REQUIRE(!fs::exists(root / "bad.txt"));
    REQUIRE((*archive)->extractAll(root / "all", options));

    const auto blockedBytes = makeArchive({{"blocked/item.txt"}, {"last.txt"}});
    auto blocked = mlib7z::Archive::openMemory(blockedBytes.data(), blockedBytes.size());
    REQUIRE(blocked);
    fs::create_directories(root / "blocked");
    {
        std::ofstream file(root / "blocked/blocked");
        file << "keep";
    }
    const auto failed = (*blocked)->extract({}, root / "blocked", options);
    REQUIRE(failed && failed->okCount == 1 && failed->errCount == 1);
    REQUIRE(failed->failedFiles == std::vector<std::string>{"blocked/item.txt"});
    REQUIRE(readFile(root / "blocked/last.txt") == "payload");
#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    REQUIRE(mlib7z_open_memory(bytes.data(), bytes.size(), nullptr, &handle) == LIB7Z_OK);
    const std::unique_ptr<mlib7z_archive_s, decltype(&mlib7z_close)> guard(handle, mlib7z_close);
    REQUIRE(mlib7z_extract_all(handle, (root / "c-abort").u8string().c_str()) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_extract_all_ex(handle, (root / "c-skip").u8string().c_str(),
                                  MLIB7Z_ERROR_POLICY_SKIP_AND_CONTINUE) == LIB7Z_OK);
    REQUIRE(readFile(root / "c-skip/last.txt") == "payload");
    REQUIRE(mlib7z_extract_all_ex(handle, root.u8string().c_str(), static_cast<mlib7z_error_policy_t>(99)) ==
            LIB7Z_ERR_INVALID_ARG);
    mlib7z_extract_options_t cOptions{};
    mlib7z_extract_options_init(&cOptions);
    const std::underlying_type_t<mlib7z_error_policy_t> invalidPolicy = 99;
    std::memcpy(&cOptions.error_policy, &invalidPolicy, sizeof(invalidPolicy));
    REQUIRE(mlib7z_extract_all_with_options(handle, root.u8string().c_str(), &cOptions) ==
            LIB7Z_ERR_INVALID_ARG);
#endif
}

void corruptEntries(const fs::path& root) {
    const std::string damaged = "unique damaged entry contents";
    mlib7z::ExtractOptions options;
    options.errorPolicy = mlib7z::ErrorPolicy::SkipAndContinue;
    for (const std::string format : {"Zip", "7z"}) {
        auto bytes = makeArchive({{"bad.txt", damaged}, {"last.txt"}}, format);
        const auto found = std::search(bytes.begin(), bytes.end(), damaged.begin(), damaged.end());
        REQUIRE(found != bytes.end());
        *found ^= 1;
        auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
        REQUIRE(archive);
        REQUIRE(!(*archive)->extractAll(root / format / "abort"));
        REQUIRE(!fs::exists(root / format / "abort/last.txt"));
        const auto result = (*archive)->extract({}, root / format / "skip", options);
        REQUIRE(result && result->okCount == 1 && result->errCount == 1);
        REQUIRE(result->failedFiles == std::vector<std::string>{"bad.txt"});
        REQUIRE(readFile(root / format / "skip/last.txt") == "payload");
        REQUIRE((*archive)->extractAll(root / format / "all", options));
    }
    // XZ reports a failed operation and then returns the decoder error as well.
    // Both signals must count as one failed item.
    auto bytes = makeArchive({{"file", damaged}}, "XZ");
    REQUIRE(bytes.size() > 12);
    bytes[bytes.size() - 5] ^= 1;
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive);
    REQUIRE((*archive)->extract({}, root / "xz-abort").error() == ErrorCode::DataError);
    const auto result = (*archive)->extract({}, root / "xz-skip", options);
    REQUIRE(result && result->okCount == 0 && result->errCount == 1);
    REQUIRE(result->failedFiles == std::vector<std::string>{"file"});
}
} // namespace

int main(int argc, char** argv) {
    try {
        REQUIRE(argc == 2);
        const TempDirectory temporary;
        preallocation(temporary.path);
        topology();
        lockedTopology(fs::u8path(argv[1]));
        pathErrors(temporary.path / "paths");
        corruptEntries(temporary.path / "corrupt");
        std::puts("Preallocation, topology, C ABI and extraction resilience passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
