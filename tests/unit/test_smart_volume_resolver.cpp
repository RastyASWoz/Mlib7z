#include "lib7z/archive/VolumeResolver.h"
#include "lib7z/mlib7z.hpp"
#ifdef MLIB7Z_TEST_FFI
#include "lib7z/ffi/lib7z.h"
#endif

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>

namespace fs = std::filesystem;
using lib7z::ErrorCode;
using lib7z::archive::SmartVolumeResolver;
using mlib7z::Archive;
static int failures = 0;
#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__); ++failures; \
} } while (0)

static auto readFile(const fs::path& path) -> std::vector<uint8_t> {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

struct Temporary {
    fs::path path;
    explicit Temporary(const fs::path& parent)
        : path(parent / ("smart-volumes-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()))) {
        fs::create_directories(path);
    }
    ~Temporary() { std::error_code error; fs::remove_all(path, error); }
};

static void verifyArchive(const fs::path& path, size_t volumes, const std::string& password = "") {
    auto opened = Archive::open(path, password);
    CHECK(opened);
    if (!opened) return;
    CHECK((*opened)->volumeCount() == volumes);
    CHECK((*opened)->volumePaths().size() == volumes);
    CHECK((*opened)->count() != 0);
    auto integrity = (*opened)->test();
    CHECK(integrity);
    if (integrity) CHECK(integrity->errCount == 0);
    for (size_t i = 0; i < (*opened)->count(); ++i) {
        const auto entry = (*opened)->item(i);
        CHECK(entry);
        if (!entry || entry->isDir) continue;
        std::vector<uint8_t> data;
        CHECK((*opened)->extractToMemory(i, data));
        CHECK(data.size() == entry->size);
    }
#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    CHECK(mlib7z_open_file(path.u8string().c_str(), password.c_str(), &handle) == LIB7Z_OK);
    CHECK(handle != nullptr);
    size_t count = 0;
    CHECK(mlib7z_volume_count(handle, &count) == LIB7Z_OK);
    CHECK(count == volumes);
    CHECK(mlib7z_volume_count(handle, nullptr) == LIB7Z_ERR_INVALID_ARG);
    mlib7z_close(handle);
#endif
}

static void verifyMissing(const fs::path& path, size_t index) {
    const auto resolved = SmartVolumeResolver::resolve(path);
    CHECK(resolved.isMultiVolume);
    CHECK(resolved.status == ErrorCode::VolumeMissing);
    CHECK(resolved.missingVolumeIndex == index);
    CHECK(Archive::open(path).error() == ErrorCode::VolumeMissing);
    CHECK(Archive::openLocked(path).error() == ErrorCode::VolumeMissing);
#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    CHECK(mlib7z_open_file(path.u8string().c_str(), nullptr, &handle) == LIB7Z_ERR_VOLUME_MISSING);
    CHECK(handle == nullptr);
#endif
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const auto fixtures = fs::u8path(argv[1]);
    Temporary temp(fs::u8path(argv[2]));
#ifdef MLIB7Z_ENABLE_UNRAR
    const auto rar5 = fixtures / "rar-advanced/rar5-solid";
    const auto rar4 = fixtures / "rar-advanced/rar4-old-names";
    const auto result = SmartVolumeResolver::resolve(rar5 / "archive.part2.rar");
    CHECK(result.status == ErrorCode::Ok);
    CHECK(result.isMultiVolume);
    CHECK(result.volumes.size() == 3);
    if (result.volumes.size() == 3) {
        CHECK(result.volumes[0].filename() == "archive.part1.rar");
        CHECK(result.volumes[2].filename() == "archive.part3.rar");
    }
    verifyArchive(rar5 / "archive.part2.rar", 3);
    verifyArchive(rar4 / "archive.rar", 7);
    verifyArchive(rar4 / "archive.r02", 7);

    const auto renamed = temp.path / "renamed";
    fs::create_directory(renamed);
    fs::copy_file(rar5 / "archive.part1.rar", renamed / "archive.part1.rar");
    fs::copy_file(rar5 / "archive.part2.rar", renamed / "archive.part2 (1).rar");
    fs::copy_file(rar5 / "archive.part3.rar", renamed / "archive (2).part3.rar");
    verifyArchive(renamed / "archive.part2 (1).rar", 3);
    fs::rename(renamed / "archive.part2 (1).rar", renamed / "beta.rar");
    verifyArchive(renamed / "archive.part1.rar", 3);
    fs::rename(renamed / "archive.part1.rar", renamed / "alpha.bin");
    fs::rename(renamed / "archive (2).part3.rar", renamed / "gamma.data");
    verifyArchive(renamed / "beta.rar", 3);
    fs::copy_file(renamed / "alpha.bin", renamed / "duplicate.bin");
    CHECK(SmartVolumeResolver::resolve(renamed / "gamma.data").status == ErrorCode::InvalidArg);
    fs::remove(renamed / "duplicate.bin");
    fs::remove(renamed / "beta.rar");
    verifyMissing(renamed / "gamma.data", 2);
    fs::remove(renamed / "alpha.bin");
    verifyMissing(renamed / "gamma.data", 1);

    const auto trailing5 = temp.path / "trailing-rar5";
    fs::create_directory(trailing5);
    fs::copy_file(rar5 / "archive.part1.rar", trailing5 / "archive.part1.rar");
    fs::copy_file(rar5 / "archive.part2.rar", trailing5 / "archive.part2.rar");
    verifyMissing(trailing5 / "archive.part1.rar", 3);
    verifyMissing(trailing5 / "archive.part2.rar", 3);
    fs::remove(trailing5 / "archive.part2.rar");
    verifyMissing(trailing5 / "archive.part1.rar", 2);

    const auto trailing5Enc = temp.path / "trailing-rar5-headers";
    fs::create_directory(trailing5Enc);
    const auto rar5Headers = fixtures / "rar-advanced/rar5-solid-headers";
    fs::copy_file(rar5Headers / "archive.part1.rar", trailing5Enc / "archive.part1.rar");
    fs::copy_file(rar5Headers / "archive.part2.rar", trailing5Enc / "archive.part2.rar");
    const std::string rarSecret = u8"\u5BC6\u94A5\U0001F600-rar";
    const auto encMissing = SmartVolumeResolver::resolve(trailing5Enc / "archive.part1.rar", rarSecret);
    CHECK(encMissing.isMultiVolume);
    CHECK(encMissing.status == ErrorCode::VolumeMissing);
    CHECK(encMissing.missingVolumeIndex == 3);
    CHECK(Archive::open(trailing5Enc / "archive.part1.rar", rarSecret).error() == ErrorCode::VolumeMissing);

    const auto trailing4 = temp.path / "trailing-rar4";
    fs::create_directory(trailing4);
    fs::copy_file(rar4 / "archive.rar", trailing4 / "archive.rar");
    fs::copy_file(rar4 / "archive.r00", trailing4 / "archive.r00");
    verifyMissing(trailing4 / "archive.rar", 3);

#endif

    const auto single = fixtures / "header-encryption/headers.7z";
    const auto singleResult = SmartVolumeResolver::resolve(single);
    CHECK(singleResult.status == ErrorCode::Ok);
    CHECK(!singleResult.isMultiVolume);
    CHECK(singleResult.volumes == std::vector<fs::path>{single});
    verifyArchive(single, 1, "secret");
    const auto bytes = readFile(single);
    CHECK(bytes.size() >= 96);
    if (bytes.size() < 96) return 1;
    const auto split = temp.path / "split";
    fs::create_directory(split);
    const std::vector<std::string> names{"payload.7z.001", "payload (2).7z.002", "payload.7z (1).003"};
    for (size_t i = 0; i < names.size(); ++i) {
        const size_t start = i * bytes.size() / 3;
        const size_t end = (i + 1) * bytes.size() / 3;
        std::ofstream file(split / names[i], std::ios::binary);
        file.write(reinterpret_cast<const char*>(bytes.data() + start), static_cast<std::streamsize>(end - start));
    }
    verifyArchive(split / names[1], 3, "secret");
    auto locked = Archive::openLocked(split / names[2]);
    CHECK(locked);
    if (locked) {
        CHECK((*locked)->volumeCount() == 3);
        CHECK((*locked)->isHeaderEncrypted());
        CHECK((*locked)->unlock("secret"));
    }
    locked = ErrorCode::Fail; // Release the volume streams before changing files.
    fs::remove(split / names[1]);
    verifyMissing(split / names[2], 2);
    fs::remove(split / names[0]);
    verifyMissing(split / names[2], 1);
#ifdef MLIB7Z_TEST_FFI
    size_t count = 99;
    CHECK(mlib7z_volume_count(nullptr, &count) == LIB7Z_ERR_INVALID_ARG);
    CHECK(count == 0);
    static_assert(static_cast<int>(ErrorCode::VolumeMissing) == LIB7Z_ERR_VOLUME_MISSING,
                  "C++ and C ABI volume-missing error codes must match");
    CHECK(std::string(lib7z_error_string(LIB7Z_ERR_VOLUME_MISSING)) == "Missing volume in multi-part archive");
#endif
    return failures ? 1 : 0;
}
