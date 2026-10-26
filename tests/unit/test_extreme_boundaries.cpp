#include "lib7z/io/FileIO.h"
#include "lib7z/mlib7z.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

namespace fs = std::filesystem;
using mlib7z::ErrorCode;

#define REQUIRE(value)                                                                              \
    do {                                                                                            \
        if (!(value))                                                                               \
            throw std::runtime_error(std::string(#value) + " at line " + std::to_string(__LINE__)); \
    } while (0)

namespace {
auto native(const fs::path& path) -> fs::path {
#ifdef _WIN32
    auto value = path.native();
    std::replace(value.begin(), value.end(), L'/', L'\\');
    auto absolute = fs::absolute(fs::path(value)).lexically_normal();
    absolute.make_preferred();
    if (absolute.native().compare(0, 4, L"\\\\?\\") != 0)
        return fs::path(L"\\\\?\\" + absolute.native());
    return absolute;
#else
    return path;
#endif
}

struct TempDirectory {
    fs::path path = fs::temp_directory_path() /
                    ("mlib7z-extreme-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { REQUIRE(fs::create_directory(path)); }
    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(native(path), ignored);
    }
};

auto read(const fs::path& path) -> std::vector<uint8_t> {
    std::ifstream input(native(path), std::ios::binary);
    REQUIRE(input.good());
    return {std::istreambuf_iterator<char>(input), {}};
}

void write(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream output(native(path), std::ios::binary);
    REQUIRE(output.good());
    if (!bytes.empty())
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    REQUIRE(output.good());
}

void longPaths(const fs::path& root) {
    std::string name;
    for (unsigned i = 0; i < 24; ++i)
        name += "nested_" + std::to_string(i) + "/";
    name += u8"目录/" + std::string(80, 'x') + ".txt";
    REQUIRE(name.size() > 280);
    const std::vector<uint8_t> payload{'l', 'o', 'n', 'g', '\n'};
    const auto source = root / "source.txt";
    write(source, payload);
    const auto archivePath = root / "long.zip";
    mlib7z::CreateOptions options;
    options.format = "zip";
    options.method = "Copy";
    REQUIRE(mlib7z::Archive::addFiles(archivePath, {{source, name}}, options));
    auto archive = mlib7z::Archive::open(archivePath);
    REQUIRE(archive && (*archive)->count() == 1);
    REQUIRE((*archive)->item(0)->name == name);

    // The first extraction passes ordinary absolute paths to the library.
    // The second verifies that an explicit extended prefix stays valid.
    for (int mode = 0; mode < 2; ++mode) {
        auto destination = root / (mode ? "prefixed" : "plain");
        if (mode)
            destination = native(destination);
        const auto extracted = (*archive)->extractAll(destination);
        if (!extracted)
            throw std::runtime_error("long path extraction mode " + std::to_string(mode) + " error " +
                                     std::to_string(static_cast<int>(extracted.error())));
        const auto file = destination / fs::u8path(name);
        REQUIRE(fs::exists(native(file)));
        REQUIRE(read(file) == payload);
        const auto sourceTime = fs::last_write_time(source);
        const auto targetTime = fs::last_write_time(native(file));
        const auto delta = std::chrono::duration_cast<std::chrono::seconds>(targetTime - sourceTime).count();
        REQUIRE(delta >= -2 && delta <= 2);

        // Exercise CreateFileW directly, including forward slashes and reopen.
        auto path = file.u8string();
        if (!mode)
            std::replace(path.begin(), path.end(), '\\', '/');
        lib7z::io::FileWriter writer;
        REQUIRE(writer.createAlways(path.c_str()));
        REQUIRE(writer.writeFull(payload.data(), payload.size()));
        writer.close();
        lib7z::io::FileReader reader;
        REQUIRE(reader.open(path.c_str()));
        std::vector<uint8_t> actual(payload.size());
        REQUIRE(reader.readFull(actual.data(), actual.size()));
        REQUIRE(actual == payload);
        reader.close();

        // Open an archive stored at a long path through the facade as well.
        const auto deepArchive = file.parent_path() / "deep.zip";
        const auto archiveBytes = read(archivePath);
        lib7z::io::FileWriter archiveWriter;
        REQUIRE(archiveWriter.createNew(deepArchive.u8string().c_str()));
        REQUIRE(archiveWriter.writeFull(archiveBytes.data(), archiveBytes.size()));
        archiveWriter.close();
        auto reopened = mlib7z::Archive::open(deepArchive);
        REQUIRE(reopened && (*reopened)->count() == 1);
    }
}

void truncatedInputs(const fs::path& root, const fs::path& corpus) {
    REQUIRE(mlib7z::Archive::openMemory(nullptr, 0).error() == ErrorCode::InvalidArg);
    std::vector<std::vector<uint8_t>> cases{{}, {0x37}, {0x50}, {0x1f}};
    for (const auto* seed : {"seed.7z", "stored.zip", "seed.tar"}) {
        const auto bytes = read(corpus / seed);
        const size_t header = std::string(seed) == "seed.tar" ? 512 : 32;
        for (const size_t length : {size_t{2}, header / 2})
            cases.emplace_back(bytes.begin(), bytes.begin() + length);
    }
    unsigned index = 0;
    for (const auto& bytes : cases) {
        auto memory = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
        REQUIRE(!memory && memory.error() != ErrorCode::Ok);
        const auto file = root / ("truncated-" + std::to_string(index++));
        write(file, bytes);
        auto disk = mlib7z::Archive::open(file);
        REQUIRE(!disk && disk.error() != ErrorCode::Ok);
    }
}

auto get32(const std::vector<uint8_t>& bytes, size_t offset) -> uint32_t {
    REQUIRE(offset + 4 <= bytes.size());
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= uint32_t{bytes[offset + i]} << (8 * i);
    return value;
}

void put(std::vector<uint8_t>& bytes, size_t offset, uint64_t value, size_t width) {
    REQUIRE(offset + width <= bytes.size());
    for (size_t i = 0; i < width; ++i)
        bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

void hugeUnpackSize(const fs::path& corpus) {
    auto bytes = read(corpus / "stored.zip");
    const auto oldEnd = bytes.size() - 22;
    REQUIRE(get32(bytes, oldEnd) == 0x06054b50);
    const size_t central = get32(bytes, oldEnd + 16);
    REQUIRE(get32(bytes, central) == 0x02014b50);
    const size_t nameLength = bytes.at(central + 28) | (size_t{bytes.at(central + 29)} << 8);
    REQUIRE(bytes.at(central + 30) == 0 && bytes.at(central + 31) == 0);
    // ZIP64 extra field: 0x0001, eight bytes of uncompressed size.
    std::vector<uint8_t> extra(12);
    put(extra, 0, 1, 2);
    put(extra, 2, 8, 2);
    const uint64_t huge = uint64_t{100} * 1024 * 1024 * 1024;
    put(extra, 4, huge, 8);
    bytes.insert(bytes.begin() + central + 46 + nameLength, extra.begin(), extra.end());
    put(bytes, central + 6, 45, 2); // ZIP64 minimum reader version.
    put(bytes, central + 24, 0xffffffffu, 4);
    put(bytes, central + 30, extra.size(), 2);
    const auto end = oldEnd + extra.size();
    put(bytes, end + 12, get32(bytes, end + 12) + extra.size(), 4);
    auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(archive && (*archive)->count() == 1);
    REQUIRE((*archive)->item(0)->size == huge);
    std::vector<uint8_t> output{1, 2, 3};
    REQUIRE((*archive)->extractToMemory(0, output).error() == ErrorCode::OutOfMemory);
    REQUIRE(output == std::vector<uint8_t>({1, 2, 3}));
    REQUIRE((*archive)->extractToMemory(1, output).error() == ErrorCode::InvalidArg);
    REQUIRE(output == std::vector<uint8_t>({1, 2, 3}));
}
} // namespace

int main(int argc, char** argv) {
    try {
        REQUIRE(argc == 2);
        TempDirectory temporary;
        const auto corpus = fs::u8path(argv[1]);
        longPaths(temporary.path);
        truncatedInputs(temporary.path, corpus);
        hugeUnpackSize(corpus);
        std::cout << "Extreme boundaries passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
