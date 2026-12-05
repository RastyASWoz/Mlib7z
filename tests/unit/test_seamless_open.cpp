#include "lib7z/archive/VolumeResolver.h"
#include "lib7z/core/FormatDetector.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/mlib7z.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <stdexcept>

using namespace lib7z;
namespace fs = std::filesystem;
using Bytes = std::vector<Byte>;
#define REQUIRE(expr) do { if (!(expr)) throw std::runtime_error(#expr); } while (0)

static void put(Bytes& bytes, UInt64 value, size_t width) {
    for (size_t i = 0; i < width; ++i) bytes.push_back(static_cast<Byte>(value >> (8 * i)));
}
static void set(Bytes& bytes, size_t at, UInt64 value, size_t width) {
    for (size_t i = 0; i < width; ++i) bytes[at + i] = static_cast<Byte>(value >> (8 * i));
}
static UInt32 crc(const Bytes& bytes) {
    UInt32 value = UINT32_MAX;
    for (Byte byte : bytes) {
        value ^= byte;
        for (unsigned i = 0; i < 8; ++i) value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1)));
    }
    return ~value;
}
static void save(const fs::path& path, const Bytes& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    REQUIRE(file.good());
}
static void verify(const fs::path& path, size_t count) {
    auto opened = mlib7z::Archive::open(path);
    REQUIRE(opened);
    REQUIRE((*opened)->volumeCount() == count);
    auto tested = (*opened)->test();
    REQUIRE(tested && tested->errCount == 0);
    for (size_t i = 0; i < (*opened)->count(); ++i) {
        Bytes output;
        REQUIRE((*opened)->extractToMemory(i, output));
        REQUIRE(output.size() == (*opened)->item(i)->size);
    }
}
static Bytes pe(size_t offset) {
    Bytes bytes(offset);
    bytes[0] = 'M'; bytes[1] = 'Z';
    set(bytes, 60, 128, 4);
    bytes[128] = 'P'; bytes[129] = 'E';
    set(bytes, 134, 1, 2);
    set(bytes, 152 + 16, offset - 512, 4);
    set(bytes, 152 + 20, 512, 4);
    return bytes;
}
static void zipSplit(const fs::path& root, bool zip64) {
    Bytes bytes{'P', 'K', 7, 8};
    std::vector<size_t> locals;
    std::vector<Bytes> payloads{Bytes(100, 'a'), Bytes(70, 'b')};
    for (size_t i = 0; i < 2; ++i) {
        locals.push_back(bytes.size());
        Bytes header(30);
        set(header, 0, 0x04034b50, 4); set(header, 4, 20, 2);
        set(header, 14, crc(payloads[i]), 4);
        set(header, 18, payloads[i].size(), 4); set(header, 22, payloads[i].size(), 4);
        set(header, 26, 1, 2);
        bytes.insert(bytes.end(), header.begin(), header.end()); bytes.push_back(static_cast<Byte>('a' + i));
        bytes.insert(bytes.end(), payloads[i].begin(), payloads[i].end());
    }
    const size_t central = bytes.size();
    for (size_t i = 0; i < 2; ++i) {
        Bytes header(46);
        set(header, 0, 0x02014b50, 4); set(header, 6, 20, 2);
        set(header, 16, crc(payloads[i]), 4);
        set(header, 20, payloads[i].size(), 4); set(header, 24, payloads[i].size(), 4);
        set(header, 28, 1, 2);
        set(header, 34, i, 2); set(header, 42, locals[i] - (i ? 60 : 0), 4);
        bytes.insert(bytes.end(), header.begin(), header.end()); bytes.push_back(static_cast<Byte>('a' + i));
    }
    const size_t centralSize = bytes.size() - central;
    if (zip64) {
        const auto record = bytes.size();
        put(bytes, 0x06064b50, 4); put(bytes, 44, 8); put(bytes, 45, 2); put(bytes, 45, 2);
        put(bytes, 2, 4); put(bytes, 2, 4); put(bytes, 2, 8); put(bytes, 2, 8);
        put(bytes, centralSize, 8); put(bytes, central - 200, 8);
        put(bytes, 0x07064b50, 4); put(bytes, 2, 4); put(bytes, record - 200, 8); put(bytes, 3, 4);
    }
    put(bytes, 0x06054b50, 4); put(bytes, 2, 2); put(bytes, 2, 2);
    put(bytes, zip64 ? UINT16_MAX : 2, 2); put(bytes, zip64 ? UINT16_MAX : 2, 2);
    put(bytes, zip64 ? UINT32_MAX : centralSize, 4); put(bytes, zip64 ? UINT32_MAX : central - 200, 4); put(bytes, 0, 2);
    const auto folder = root / (zip64 ? "zip64" : "zip");
    fs::create_directory(folder);
    save(folder / "sample.z01", Bytes(bytes.begin(), bytes.begin() + 60));
    save(folder / "sample (1).z02", Bytes(bytes.begin() + 60, bytes.begin() + 200));
    save(folder / "sample.zip", Bytes(bytes.begin() + 200, bytes.end()));
    verify(folder / "sample.zip", 3); verify(folder / "sample (1).z02", 3);
    fs::remove(folder / "sample (1).z02");
    auto missing = archive::SmartVolumeResolver::resolve(folder / "sample.zip");
    REQUIRE(missing.status == ErrorCode::VolumeMissing && missing.missingVolumeIndex == 2);
    REQUIRE(missing.missingVolumeName == "sample.z02");
    save(folder / "sample.z02", Bytes(bytes.begin() + 60, bytes.begin() + 200));
    fs::remove(folder / "sample.zip");
    missing = archive::SmartVolumeResolver::resolve(folder / "sample.z01");
    REQUIRE(missing.status == ErrorCode::VolumeMissing && missing.missingVolumeName == "sample.zip");
}
#ifdef MLIB7Z_ENABLE_UNRAR
static void record(Bytes& bytes, const Bytes& body) {
    REQUIRE(body.size() < 128);
    Bytes header{static_cast<Byte>(body.size())};
    header.insert(header.end(), body.begin(), body.end());
    put(bytes, crc(header), 4); bytes.insert(bytes.end(), header.begin(), header.end());
}
static Bytes rar(size_t volume, bool next) {
    Bytes bytes{'R', 'a', 'r', '!', 0x1a, 7, 1, 0};
    record(bytes, {1, 0, 3, static_cast<Byte>(volume)});
    Bytes file{2, 2, 3, 4, 3, 0};
    put(file, crc({'a', 'b', 'c'}), 4);
    file.insert(file.end(), {0, 0, 1, static_cast<Byte>('a' + volume)});
    record(bytes, file); bytes.insert(bytes.end(), {'a', 'b', 'c'});
    record(bytes, {5, 0, static_cast<Byte>(next)});
    return bytes;
}
static void rarVolumes(const fs::path& root) {
    const auto folder = root / "rar"; fs::create_directory(folder);
    auto first = pe(1024); const auto payload = rar(0, true);
    first.insert(first.end(), payload.begin(), payload.end());
    save(folder / "sample.exe", first); save(folder / "sample.part2.rar", rar(1, false));
    verify(folder / "sample.exe", 2); verify(folder / "sample.part2.rar", 2);
    auto resolved = archive::SmartVolumeResolver::resolve(folder / "sample.exe");
    REQUIRE(resolved.firstVolumeOffset == 1024);
    fs::rename(folder / "sample.exe", folder / "a.zip");
    fs::rename(folder / "sample.part2.rar", folder / "b.zip");
    verify(folder / "b.zip", 2);
    save(folder / "duplicate.bin", rar(1, false));
    REQUIRE(archive::SmartVolumeResolver::resolve(folder / "a.zip").status == ErrorCode::InvalidArg);
    fs::remove(folder / "duplicate.bin"); fs::remove(folder / "b.zip");
    REQUIRE(archive::SmartVolumeResolver::resolve(folder / "a.zip").status == ErrorCode::VolumeMissing);
}
#endif

static void candidates(const fs::path& root) {
    save(root / "payload", {'a', 'b', 'c'});
    mlib7z::CreateOptions options; options.format = "7z";
    REQUIRE(mlib7z::Archive::create(root / "inner.7z", {root / "payload"}, options));
    std::ifstream input(root / "inner.7z", std::ios::binary);
    Bytes archive{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()}; input.close();
    auto prefixed = pe((65u << 20) + 512);
    prefixed.insert(prefixed.end(), archive.begin(), archive.end());
    io::MemoryReader reader(prefixed);
    auto detected = core::FormatDetector::detectEx(&reader, ".zip");
    REQUIRE(detected.format == "7z" && detected.baseOffset == (65u << 20) + 512);
    auto opened = mlib7z::Archive::openMemory(prefixed.data(), prefixed.size()); REQUIRE(opened);
    Bytes decoy(4096); decoy[0] = 0x1f; decoy[1] = 0x8b;
    decoy.insert(decoy.end(), archive.begin(), archive.end());
    save(root / "disguised.zip", decoy);
    opened = mlib7z::Archive::open(root / "disguised.zip");
    REQUIRE(opened && (*opened)->formatName() == "7z" && (*opened)->detectedOffset() == 4096);
    auto memory = mlib7z::Archive::openMemory(decoy.data(), decoy.size());
    REQUIRE(memory && (*memory)->formatName() == "7z");
}
int main() {
    const auto root = fs::temp_directory_path() / ("mlib7z-seamless-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directory(root);
    int result = 0;
    try {
        zipSplit(root, false);
        zipSplit(root, true);
#ifdef MLIB7Z_ENABLE_UNRAR
        rarVolumes(root);
#endif
        candidates(root);
    }
    catch (const std::exception& error) { std::fprintf(stderr, "%s\n", error.what()); result = 1; }
    std::error_code ignored; fs::remove_all(root, ignored);
    return result;
}
