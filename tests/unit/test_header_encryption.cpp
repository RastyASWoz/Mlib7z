#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/ffi/lib7z.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/mlib7z.hpp"

#include <cstdio>
#include <fstream>
#include <iterator>

static int failures = 0;
#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            std::fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__); \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

static auto readFile(const std::filesystem::path& path) -> std::vector<uint8_t> {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

static void verify(mlib7z::Archive& archive) {
    CHECK(!archive.isHeaderEncrypted());
    CHECK(archive.count() == 3);
    const auto items = archive.items();
    CHECK(items.size() == 3);
    bool found = false;
    for (size_t i = 0; i < items.size(); ++i) {
        CHECK(items[i].encrypted);
        if (items[i].name != "payload.txt")
            continue;
        found = true;
        const std::string expected = "Encrypted metadata unlock test\n";
        CHECK(items[i].size == expected.size());
        std::vector<uint8_t> data;
        CHECK(archive.extractToMemory(i, data));
        CHECK(std::string(data.begin(), data.end()) == expected);
    }
    CHECK(found);
}

static void verifyC(mlib7z_archive_t handle) {
    CHECK(mlib7z_is_header_encrypted(handle) == 0);
    size_t count = 0;
    CHECK(mlib7z_item_count(handle, &count) == LIB7Z_OK);
    CHECK(count == 3);
    bool found = false;
    for (size_t i = 0; i < count; ++i) {
        mlib7z_item_info_t info{};
        CHECK(mlib7z_item_info(handle, i, &info) == LIB7Z_OK);
        if (!info.name || std::string(info.name) != "payload.txt")
            continue;
        found = true;
        CHECK(info.encrypted == 1);
        const std::string expected = "Encrypted metadata unlock test\n";
        CHECK(info.size == expected.size());
        uint8_t* data = nullptr;
        size_t size = 0;
        CHECK(mlib7z_extract_item_to_memory(handle, i, &data, &size) == LIB7Z_OK);
        CHECK(size == expected.size());
        CHECK(data != nullptr);
        if (data)
            CHECK(std::string(reinterpret_cast<char*>(data), size) == expected);
        mlib7z_free_memory(data);
    }
    CHECK(found);
}

#ifdef MLIB7Z_ENABLE_UNRAR
static void verifyRar(mlib7z::Archive& archive) {
    CHECK(!archive.isHeaderEncrypted());
    CHECK(archive.count() == 7);
    const auto entries = archive.items();
    CHECK(entries.size() == 7);
    bool found = false;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].name != "branch.bin")
            continue;
        found = true;
        CHECK(entries[i].encrypted);
        std::vector<uint8_t> data, expected;
        for (uint32_t n = 0; n < 25000; ++n)
            for (unsigned branch = 0; branch < 2; ++branch) {
                expected.push_back(branch ? 0xE9 : 0xE8);
                uint32_t value = n * (branch ? 7 : 11);
                for (unsigned byte = 0; byte < 4; ++byte)
                    expected.push_back(static_cast<uint8_t>(value >> (byte * 8)));
            }
        CHECK(archive.extractToMemory(i, data));
        CHECK(data == expected);
    }
    CHECK(found);
}

static void testRar(const std::filesystem::path& fixtures) {
    using mlib7z::Archive;
    using mlib7z::ErrorCode;
    const std::string secret = u8"\u5BC6\u94A5\U0001F600-rar";
    for (unsigned version : {4u, 5u}) {
        const auto path = fixtures / ("rar" + std::to_string(version) + "-m5-solid-headers.rar");
        const auto bytes = readFile(path);
        CHECK(!bytes.empty());
        CHECK(Archive::open(path).error() == ErrorCode::PasswordRequired);
        CHECK(Archive::open(path, "incorrect").error() == ErrorCode::WrongPassword);
        auto correct = Archive::open(path, secret);
        CHECK(correct);
        if (correct)
            verifyRar(**correct);
        if (version == 5) {
            // The first RAR5 header is the encryption descriptor. Remove its optional
            // check so incorrect passwords must fail decrypted header size/CRC checks.
            auto unchecked = bytes;
            CHECK(unchecked.size() > 46);
            if (unchecked.size() > 46) {
                CHECK(unchecked[12] == 33 && unchecked[13] == 4 && unchecked[14] == 0 && unchecked[15] == 0 &&
                      unchecked[16] == 1);
                unchecked.erase(unchecked.begin() + 34, unchecked.begin() + 46);
                unchecked[12] -= 12;
                unchecked[16] = 0;
                auto crc = lib7z::core::HashRegistry::instance().createHasher("CRC32");
                CHECK(crc);
                if (crc) {
                    crc->init();
                    crc->update(unchecked.data() + 12, 22);
                    crc->finalize(unchecked.data() + 8);
                    CHECK(Archive::openMemory(unchecked.data(), unchecked.size(), "incorrect").error() ==
                          ErrorCode::WrongPassword);
                    auto locked = Archive::openMemoryLocked(unchecked.data(), unchecked.size());
                    CHECK(locked);
                    if (locked) {
                        CHECK((*locked)->isHeaderEncrypted());
                        CHECK((*locked)->unlock("incorrect").error() == ErrorCode::WrongPassword);
                        CHECK((*locked)->isHeaderEncrypted());
                        CHECK((*locked)->count() == 0);
                        CHECK((*locked)->unlock(secret));
                        verifyRar(**locked);
                    }
                }
            }
        }
        for (const bool inMemory : {false, true}) {
            auto locked = inMemory ? Archive::openMemoryLocked(bytes.data(), bytes.size()) : Archive::openLocked(path);
            CHECK(locked);
            if (!locked)
                continue;
            CHECK((*locked)->isHeaderEncrypted());
            CHECK((*locked)->count() == 0);
            CHECK((*locked)->items().empty());
            for (const auto* attempt : {"incorrect", "another-incorrect"}) {
                CHECK((*locked)->unlock(attempt).error() == ErrorCode::WrongPassword);
                CHECK((*locked)->isHeaderEncrypted());
                CHECK((*locked)->count() == 0);
                CHECK((*locked)->items().empty());
            }
            CHECK((*locked)->unlock(secret));
            verifyRar(**locked);

            mlib7z_archive_t handle = nullptr;
            const auto status = inMemory ? mlib7z_open_memory(bytes.data(), bytes.size(), nullptr, &handle)
                                         : mlib7z_open_file(path.u8string().c_str(), nullptr, &handle);
            CHECK(status == LIB7Z_ERR_PASSWORD_REQUIRED);
            CHECK(handle != nullptr);
            if (handle) {
                CHECK(mlib7z_is_header_encrypted(handle) == 1);
                CHECK(mlib7z_unlock(handle, "incorrect") == LIB7Z_ERR_WRONG_PASSWORD);
                CHECK(mlib7z_is_header_encrypted(handle) == 1);
                size_t count = 99;
                CHECK(mlib7z_item_count(handle, &count) == LIB7Z_OK);
                CHECK(count == 0);
                CHECK(mlib7z_unlock(handle, secret.c_str()) == LIB7Z_OK);
                CHECK(mlib7z_is_header_encrypted(handle) == 0);
                CHECK(mlib7z_item_count(handle, &count) == LIB7Z_OK);
                CHECK(count == 7);
            }
            mlib7z_close(handle);
        }
        const auto dataOnly = fixtures / ("rar" + std::to_string(version) + "-m5-solid-data.rar");
        auto opened = Archive::open(dataOnly);
        CHECK(opened);
        if (!opened)
            continue;
        CHECK(!(*opened)->isHeaderEncrypted());
        CHECK((*opened)->count() == 7);
        const auto entries = (*opened)->items();
        for (size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].name != "branch.bin")
                continue;
            CHECK(entries[i].encrypted);
            std::vector<uint8_t> data{42};
            CHECK((*opened)->extractToMemory(i, data).error() == ErrorCode::PasswordRequired);
            CHECK(data == std::vector<uint8_t>{42});
            CHECK((*opened)->unlock("incorrect"));
            CHECK((*opened)->extractToMemory(i, data).error() == ErrorCode::WrongPassword);
            CHECK((*opened)->unlock(secret));
            verifyRar(**opened);
        }
    }
}

#endif

int main(int argc, char** argv) {
    if (argc != 3)
        return 2;
    using mlib7z::Archive;
    using mlib7z::ErrorCode;
    const auto fixtures = std::filesystem::u8path(argv[1]);
    const auto output = std::filesystem::u8path(argv[2]);
#ifdef MLIB7Z_ENABLE_UNRAR
    testRar(fixtures.parent_path() / "rar");
#endif
    const auto path = fixtures / "headers.7z";
    const auto bytes = readFile(path);
    CHECK(!bytes.empty());
    CHECK(Archive::open(path).error() == ErrorCode::PasswordRequired);
    CHECK(Archive::open(path, "incorrect").error() == ErrorCode::WrongPassword);
    CHECK(Archive::openMemory(bytes.data(), bytes.size()).error() == ErrorCode::PasswordRequired);
    CHECK(Archive::openMemory(bytes.data(), bytes.size(), "incorrect").error() == ErrorCode::WrongPassword);
    auto correct = Archive::open(path, "secret");
    CHECK(correct);
    if (correct) {
        verify(**correct);
        CHECK((*correct)->extractAll(output / "all"));
        const auto extracted = readFile(output / "all/payload.txt");
        CHECK(std::string(extracted.begin(), extracted.end()) == "Encrypted metadata unlock test\n");
        const auto entries = (*correct)->items();
        for (size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].name == "payload.txt") {
                CHECK((*correct)->extractItem(i, output / "single.txt"));
                CHECK(readFile(output / "single.txt") == extracted);
            }
        }
    }
    auto memory = Archive::openMemory(bytes.data(), bytes.size(), "secret");
    CHECK(memory);
    if (memory)
        verify(**memory);

    // Both factories retain the encrypted input until a password succeeds.
    for (const bool inMemory : {false, true}) {
        auto locked =
            inMemory ? Archive::openMemoryLocked(bytes.data(), bytes.size()) : Archive::openLocked(path, "7Z");
        CHECK(locked);
        if (!locked)
            continue;
        CHECK((*locked)->isHeaderEncrypted());
        CHECK((*locked)->count() == 0);
        CHECK((*locked)->items().empty());
        CHECK((*locked)->unlock("incorrect").error() == ErrorCode::WrongPassword);
        CHECK((*locked)->isHeaderEncrypted());
        CHECK((*locked)->count() == 0);
        CHECK((*locked)->unlock("secret"));
        verify(**locked);
        const auto destination = output / (inMemory ? "unlocked-memory" : "unlocked-file");
        CHECK((*locked)->extractAll(destination));
        const auto extracted = readFile(destination / "payload.txt");
        CHECK(std::string(extracted.begin(), extracted.end()) == "Encrypted metadata unlock test\n");
    }

    // The reader keeps its input alive across failed header decodes.
    auto reader = lib7z::core::ArchiveRegistry::instance().createReader("7z");
    CHECK(reader);
    if (reader) {
        CHECK(reader->open(std::make_unique<lib7z::io::MemoryReader>(bytes)).error() == ErrorCode::PasswordRequired);
        CHECK(reader->isHeaderEncrypted());
        CHECK(reader->numItems() == 0);
        CHECK(reader->unlock("incorrect").error() == ErrorCode::WrongPassword);
        CHECK(reader->isHeaderEncrypted());
        CHECK(reader->unlock("secret"));
        CHECK(!reader->isHeaderEncrypted());
        CHECK(reader->numItems() == 3);
    }

    const auto dataOnly = fixtures / "data-only.7z";
    const auto dataBytes = readFile(dataOnly);
    for (const bool inMemory : {false, true}) {
        auto opened =
            inMemory ? Archive::openMemoryLocked(dataBytes.data(), dataBytes.size()) : Archive::openLocked(dataOnly);
        CHECK(opened);
        if (!opened)
            continue;
        CHECK(!(*opened)->isHeaderEncrypted());
        CHECK((*opened)->count() == 3);
        CHECK((*opened)->items().size() == 3);
    }
    auto contents = Archive::open(dataOnly);
    CHECK(contents);
    if (contents) {
        CHECK(!(*contents)->isHeaderEncrypted());
        const auto entries = (*contents)->items();
        for (size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].name != "payload.txt")
                continue;
            CHECK(entries[i].encrypted);
            std::vector<uint8_t> data{42};
            CHECK((*contents)->extractToMemory(i, data).error() == ErrorCode::PasswordRequired);
            CHECK(data == std::vector<uint8_t>{42});
            CHECK((*contents)->extractItem(i, output / "missing.txt").error() == ErrorCode::PasswordRequired);
            CHECK((*contents)->extractAll(output / "missing").error() == ErrorCode::PasswordRequired);
            CHECK((*contents)->unlock("incorrect"));
            CHECK((*contents)->extractToMemory(i, data).error() == ErrorCode::WrongPassword);
            CHECK((*contents)->extractItem(i, output / "wrong.txt").error() == ErrorCode::WrongPassword);
            CHECK((*contents)->extractAll(output / "wrong").error() == ErrorCode::WrongPassword);
            CHECK((*contents)->unlock("secret"));
            CHECK((*contents)->extractToMemory(i, data));
            CHECK(std::string(data.begin(), data.end()) == "Encrypted metadata unlock test\n");
        }
    }

    CHECK(mlib7z_is_header_encrypted(nullptr) == 0);
    CHECK(mlib7z_unlock(nullptr, "secret") == LIB7Z_ERR_INVALID_ARG);
    for (const bool inMemory : {false, true}) {
        mlib7z_archive_t locked = nullptr;
        const auto status = inMemory ? mlib7z_open_memory(bytes.data(), bytes.size(), "", &locked)
                                     : mlib7z_open_file(path.u8string().c_str(), nullptr, &locked);
        CHECK(status == LIB7Z_ERR_PASSWORD_REQUIRED);
        CHECK(locked != nullptr);
        if (locked) {
            CHECK(mlib7z_is_header_encrypted(locked) == 1);
            size_t count = 99;
            CHECK(mlib7z_item_count(locked, &count) == LIB7Z_OK);
            CHECK(count == 0);
            CHECK(mlib7z_unlock(locked, "incorrect") == LIB7Z_ERR_WRONG_PASSWORD);
            CHECK(mlib7z_is_header_encrypted(locked) == 1);
            CHECK(mlib7z_item_count(locked, &count) == LIB7Z_OK);
            CHECK(count == 0);
            CHECK(mlib7z_unlock(locked, "secret") == LIB7Z_OK);
            verifyC(locked);
        }
        mlib7z_close(locked);

        mlib7z_archive_t reopened = nullptr;
        const auto wrong = inMemory ? mlib7z_open_memory(bytes.data(), bytes.size(), "incorrect", &reopened)
                                    : mlib7z_open_file(path.u8string().c_str(), "incorrect", &reopened);
        CHECK(wrong == LIB7Z_ERR_WRONG_PASSWORD);
        CHECK(reopened == nullptr);
        mlib7z_close(reopened);
        reopened = nullptr;
        const auto correctPassword = inMemory ? mlib7z_open_memory(bytes.data(), bytes.size(), "secret", &reopened)
                                              : mlib7z_open_file(path.u8string().c_str(), "secret", &reopened);
        CHECK(correctPassword == LIB7Z_OK);
        CHECK(reopened != nullptr);
        if (reopened)
            verifyC(reopened);
        mlib7z_close(reopened);
    }
    mlib7z_archive_t discarded = nullptr;
    CHECK(mlib7z_open_file(path.u8string().c_str(), "", &discarded) == LIB7Z_ERR_PASSWORD_REQUIRED);
    CHECK(discarded != nullptr);
    mlib7z_close(discarded);

    mlib7z_archive_t handle = nullptr;
    CHECK(mlib7z_open_file(dataOnly.u8string().c_str(), nullptr, &handle) == LIB7Z_OK);
    if (handle) {
        CHECK(mlib7z_unlock(handle, nullptr) == LIB7Z_ERR_INVALID_ARG);
        CHECK(mlib7z_unlock(handle, "secret") == LIB7Z_OK);
        verifyC(handle);
    }
    mlib7z_close(handle);
    return failures ? 1 : 0;
}
