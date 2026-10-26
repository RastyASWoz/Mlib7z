#include "lib7z/ffi/lib7z.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/text/Encoding.h"
#include "lib7z/text/Utf.h"

#include "../../src/lib7z_core/Text/EncodingDetail.h"
#include "7zCrc.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>

namespace {
int failures = 0;
#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            std::fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__); \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

void conversion(const std::string& raw, const std::string& charset, const std::string& expected) {
    auto result = lib7z::text::convertToUtf8(raw, charset);
    if (!result)
        std::fprintf(stderr, "Conversion failed for %s: %d\n", charset.c_str(), static_cast<int>(result.error()));
    CHECK(result);
    if (result)
        CHECK(*result == expected);
}

// A small GBK converter with iconv's pointer/count and errno contract. It
// deliberately writes partial output before E2BIG and never splits a character.
struct SimulatedIconv {
    int expansions = 0;
    int flushes = 0;
    std::string trailer;

    static int convert(void* context, const char** input, size_t* inputLeft, char** output, size_t* outputLeft) {
        auto& state = *static_cast<SimulatedIconv*>(context);
        if (!input) {
            ++state.flushes;
            if (*outputLeft < state.trailer.size()) {
                ++state.expansions;
                return E2BIG;
            }
            std::memcpy(*output, state.trailer.data(), state.trailer.size());
            *output += state.trailer.size();
            *outputLeft -= state.trailer.size();
            return 0;
        }
        while (*inputLeft) {
            size_t consumed = 1;
            std::string character(1, **input);
            if (static_cast<unsigned char>(**input) >= 0x80) {
                if (static_cast<unsigned char>(**input) != 0xD6)
                    return EILSEQ;
                if (*inputLeft < 2)
                    return EINVAL;
                if (static_cast<unsigned char>((*input)[1]) != 0xD0)
                    return EILSEQ;
                consumed = 2;
                character = u8"中";
            }
            if (*outputLeft < character.size()) {
                ++state.expansions;
                return E2BIG;
            }
            std::memcpy(*output, character.data(), character.size());
            *output += character.size();
            *outputLeft -= character.size();
            *input += consumed;
            *inputLeft -= consumed;
        }
        return 0;
    }
};

void simulatedPosix() {
    using lib7z::ErrorCode;
    using lib7z::text::detail::runIconvConversion;
    std::string raw = "prefix:";
    std::string expected = raw;
    for (int i = 0; i < 100; ++i) {
        raw += "\xD6\xD0";
        expected += u8"中";
    }
    raw.append("\0suffix", 7);
    expected.append("\0suffix", 7);
    SimulatedIconv state;
    auto converted = runIconvConversion(raw, &state, SimulatedIconv::convert, 1);
    CHECK(converted && *converted == expected);
    CHECK(state.expansions > 2 && state.flushes == 1);

    // Growth during the final state flush must preserve the converted bytes.
    SimulatedIconv flushState;
    flushState.trailer = "!";
    auto flushed = runIconvConversion("A", &flushState, SimulatedIconv::convert, 1);
    CHECK(flushed && *flushed == "A!");
    CHECK(flushState.expansions == 1 && flushState.flushes == 2);

    for (const auto& invalid : {std::string("prefix:\xFF"), std::string("prefix:\xD6"), std::string("prefix:\xD6!")}) {
        SimulatedIconv errorState;
        auto result = runIconvConversion(invalid, &errorState, SimulatedIconv::convert, 1);
        CHECK(result.error() == ErrorCode::DataError);
        CHECK(errorState.flushes == 0);
    }
    SimulatedIconv emptyState;
    auto empty = runIconvConversion("", &emptyState, SimulatedIconv::convert);
    CHECK(empty && empty->empty() && emptyState.flushes == 1);
    auto allocation = runIconvConversion("", &emptyState, SimulatedIconv::convert, std::numeric_limits<size_t>::max());
    CHECK(allocation.error() == ErrorCode::OutOfMemory);
}

void charsetMappings() {
    struct Mapping {
        lib7z::UInt32 page;
        const char* name;
    };
    for (const auto& mapping :
         {Mapping{936, "GBK"}, Mapping{950, "BIG5"}, Mapping{932, "CP932"}, Mapping{20936, "GB2312"},
          Mapping{54936, "GB18030"}, Mapping{51932, "EUC-JP"}, Mapping{51949, "EUC-KR"}, Mapping{437, "CP437"},
          Mapping{65001, "UTF-8"}, Mapping{850, "CP850"}}) {
        CHECK(lib7z::text::detail::iconvCharset(mapping.page) == mapping.name);
    }
    for (lib7z::UInt32 page = 1250; page <= 1258; ++page) {
        CHECK(lib7z::text::detail::iconvCharset(page) == "WINDOWS-" + std::to_string(page));
    }
}

void put16(std::vector<uint8_t>& bytes, uint16_t value) {
    bytes.push_back(static_cast<uint8_t>(value));
    bytes.push_back(static_cast<uint8_t>(value >> 8));
}

void put32(std::vector<uint8_t>& bytes, uint32_t value) {
    put16(bytes, static_cast<uint16_t>(value));
    put16(bytes, static_cast<uint16_t>(value >> 16));
}

struct Entry {
    std::string rawName;
    uint16_t flags = 0;
    std::vector<uint8_t> extra;
};

const std::string payload = "encoding payload\n";

auto zip(const std::vector<Entry>& entries) -> std::vector<uint8_t> {
    std::vector<uint8_t> bytes;
    std::vector<uint32_t> offsets;
    CrcGenerateTable();
    const auto crc = CrcCalc(payload.data(), payload.size());
    for (const auto& entry : entries) {
        offsets.push_back(static_cast<uint32_t>(bytes.size()));
        put32(bytes, 0x04034B50);
        put16(bytes, 20);
        put16(bytes, entry.flags);
        put16(bytes, 0);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, crc);
        put32(bytes, static_cast<uint32_t>(payload.size()));
        put32(bytes, static_cast<uint32_t>(payload.size()));
        put16(bytes, static_cast<uint16_t>(entry.rawName.size()));
        put16(bytes, static_cast<uint16_t>(entry.extra.size()));
        bytes.insert(bytes.end(), entry.rawName.begin(), entry.rawName.end());
        bytes.insert(bytes.end(), entry.extra.begin(), entry.extra.end());
        bytes.insert(bytes.end(), payload.begin(), payload.end());
    }
    const auto central = static_cast<uint32_t>(bytes.size());
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto& entry = entries[i];
        put32(bytes, 0x02014B50);
        put16(bytes, 20);
        put16(bytes, 20);
        put16(bytes, entry.flags);
        put16(bytes, 0);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, crc);
        put32(bytes, static_cast<uint32_t>(payload.size()));
        put32(bytes, static_cast<uint32_t>(payload.size()));
        put16(bytes, static_cast<uint16_t>(entry.rawName.size()));
        put16(bytes, static_cast<uint16_t>(entry.extra.size()));
        put16(bytes, 0);
        put16(bytes, 0);
        put16(bytes, 0);
        put32(bytes, 0);
        put32(bytes, offsets[i]);
        bytes.insert(bytes.end(), entry.rawName.begin(), entry.rawName.end());
        bytes.insert(bytes.end(), entry.extra.begin(), entry.extra.end());
    }
    const auto centralSize = static_cast<uint32_t>(bytes.size()) - central;
    put32(bytes, 0x06054B50);
    put16(bytes, 0);
    put16(bytes, 0);
    put16(bytes, static_cast<uint16_t>(entries.size()));
    put16(bytes, static_cast<uint16_t>(entries.size()));
    put32(bytes, centralSize);
    put32(bytes, central);
    put16(bytes, 0);
    return bytes;
}

void checkFile(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    CHECK(file.is_open());
    const std::string contents{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    CHECK(contents == payload);
}

void legacyZip(const std::filesystem::path& output, const std::string& raw, const std::string& expected,
               const std::string& charset, const std::string& alias) {
    auto bytes = zip({{raw, 0, {}}, {u8"日本語.txt", 0x800, {}}});
    auto opened = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    CHECK(opened);
    if (!opened)
        return;
    auto& archive = **opened;
    CHECK(archive.encoding().empty());
    auto initial = archive.item(0);
    CHECK(initial && initial->rawName == raw);
    CHECK(initial && initial->name == lib7z::text::cp437ToUtf8(raw));
    CHECK(archive.setEncoding(charset));
    CHECK(archive.encoding() == charset);
    CHECK(archive.item(0)->name == expected);
    CHECK(archive.item(0)->rawName == raw);
    CHECK(archive.items()[0].name == expected);
    CHECK(archive.item(1)->name == u8"日本語.txt");
    CHECK(archive.item(1)->rawName == u8"日本語.txt");
    CHECK(archive.setEncoding(alias));
    CHECK(archive.item(0)->name == expected);
    CHECK(archive.setEncoding("UTF-8").error() == lib7z::ErrorCode::DataError);
    CHECK(archive.encoding() == alias);
    CHECK(archive.item(0)->name == expected);
    CHECK(archive.setEncoding("unknown-charset").error() == lib7z::ErrorCode::Unsupported);
    CHECK(archive.item(0)->name == expected);
    CHECK(archive.extractAll(output / "cpp"));
    checkFile(output / "cpp" / std::filesystem::u8path(expected));
    CHECK(archive.extractItem(0, output / "cpp-item" / std::filesystem::u8path(expected)));
    checkFile(output / "cpp-item" / std::filesystem::u8path(expected));
    CHECK(archive.setEncoding(""));
    CHECK(archive.encoding().empty());
    CHECK(archive.item(0)->name == initial->name);
    CHECK(archive.item(0)->rawName == raw);

    // Info-ZIP Unicode Path extras take precedence while original bytes remain available.
    Entry unicode{raw, 0, {}};
    const std::string unicodeName = u8"统一名称.txt";
    put16(unicode.extra, 0x7075);
    put16(unicode.extra, static_cast<uint16_t>(5 + unicodeName.size()));
    unicode.extra.push_back(1);
    put32(unicode.extra, CrcCalc(raw.data(), raw.size()));
    unicode.extra.insert(unicode.extra.end(), unicodeName.begin(), unicodeName.end());
    const auto unicodeBytes = zip({unicode});
    auto unicodeArchive = mlib7z::Archive::openMemory(unicodeBytes.data(), unicodeBytes.size());
    CHECK(unicodeArchive);
    if (unicodeArchive) {
        CHECK((*unicodeArchive)->setEncoding("CP932"));
        CHECK((*unicodeArchive)->item(0)->name == unicodeName);
        CHECK((*unicodeArchive)->item(0)->rawName == raw);
    }

#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    CHECK(mlib7z_open_memory(bytes.data(), bytes.size(), nullptr, &handle) == LIB7Z_OK);
    if (!handle)
        return;
    const char* rawPointer = nullptr;
    size_t rawLength = 0;
    CHECK(mlib7z_item_raw_name(handle, 0, &rawPointer, &rawLength) == LIB7Z_OK);
    CHECK(rawPointer && std::string(rawPointer, rawLength) == raw);
    size_t length = 0;
    CHECK(mlib7z_get_encoding(handle, nullptr, &length) == LIB7Z_OK && length == 1);
    CHECK(mlib7z_set_encoding(handle, charset.c_str()) == LIB7Z_OK);
    CHECK(mlib7z_get_encoding(handle, nullptr, &length) == LIB7Z_OK && length == charset.size() + 1);
    char encoding[16] = "keep";
    size_t shortLength = 1;
    CHECK(mlib7z_get_encoding(handle, encoding, &shortLength) == LIB7Z_ERR_FAIL);
    CHECK(shortLength == charset.size() + 1 && std::string(encoding) == "keep");
    length = sizeof(encoding);
    CHECK(mlib7z_get_encoding(handle, encoding, &length) == LIB7Z_OK);
    CHECK(std::string(encoding) == charset && length == charset.size() + 1);
    mlib7z_item_info_t info{};
    CHECK(mlib7z_item_info(handle, 0, &info) == LIB7Z_OK);
    CHECK(info.name && std::string(info.name) == expected);
    CHECK(mlib7z_set_encoding(handle, alias.c_str()) == LIB7Z_OK);
    CHECK(mlib7z_item_raw_name(handle, 0, &rawPointer, &rawLength) == LIB7Z_OK);
    CHECK(rawPointer && std::string(rawPointer, rawLength) == raw);
    CHECK(mlib7z_extract_all(handle, (output / "c").u8string().c_str()) == LIB7Z_OK);
    checkFile(output / "c" / std::filesystem::u8path(expected));
    CHECK(mlib7z_set_encoding(handle, "unknown-charset") == LIB7Z_ERR_UNSUPPORTED);
    CHECK(mlib7z_item_info(handle, 0, &info) == LIB7Z_OK);
    CHECK(info.name && std::string(info.name) == expected);
    CHECK(mlib7z_set_encoding(handle, nullptr) == LIB7Z_ERR_INVALID_ARG);
    CHECK(mlib7z_item_raw_name(handle, 99, &rawPointer, &rawLength) == LIB7Z_ERR_INVALID_ARG);
    CHECK(rawPointer == nullptr && rawLength == 0);
    CHECK(mlib7z_get_encoding(nullptr, encoding, &length) == LIB7Z_ERR_INVALID_ARG);
    CHECK(mlib7z_set_encoding(handle, "") == LIB7Z_OK);
    CHECK(mlib7z_item_info(handle, 0, &info) == LIB7Z_OK);
    CHECK(info.name && std::string(info.name) == initial->name);
    mlib7z_close(handle);
#endif
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2)
        return 2;
    charsetMappings();
    simulatedPosix();
    conversion(u8"中文/日本語.txt", "UTF-8", u8"中文/日本語.txt");
    conversion(u8"é", "65001", u8"é");
    conversion("\x82.txt", "CP437", u8"é.txt");
    CHECK(lib7z::text::convertToUtf8("\xFF", "UTF-8").error() == lib7z::ErrorCode::DataError);
    CHECK(lib7z::text::convertToUtf8("", "unknown-charset").error() == lib7z::ErrorCode::Unsupported);
    CHECK(lib7z::text::convertToUtf8("", "").error() == lib7z::ErrorCode::InvalidArg);
    for (const auto* alias : {"GBK", "CP936", "GB2312", "936", "gbk"})
        conversion("\xB2\xE2\xCA\xD4\xCE\xC4\xB5\xB5.txt", alias, u8"测试文档.txt");
    for (const auto* alias : {"SHIFT-JIS", "CP932", "932"})
        conversion("\x83\x65\x83\x58\x83\x67.txt", alias, u8"テスト.txt");
    for (const auto* alias : {"BIG5", "CP950", "950"})
        conversion("\xB4\xFA\xB8\xD5.txt", alias, u8"測試.txt");
    for (const auto* alias : {"WINDOWS-1252", "CP1252", "1252"})
        conversion("\x80.txt", alias, u8"€.txt");
    conversion("\x82.txt", "CP850", u8"é.txt");
    conversion("\xB2\xE2", "CP20936", u8"测");
#ifndef _WIN32
    // Windows does not provide code page 51932 on every installation.
    conversion("\xA5\xC6\xA5\xB9\xA5\xC8", "EUC-JP", u8"テスト");
#endif
    conversion("\xB0\xA1", "EUC-KR", u8"가");
    conversion("\xB2\xE2", "GB18030", u8"测");
    conversion(std::string("A\0\x80", 3), "CP1252", std::string("A\0", 2) + u8"€");
    conversion("", "GBK", "");
    conversion("", "BIG5", "");
    conversion("", "CP932", "");
    std::string manyEuros;
    for (int i = 0; i < 256; ++i)
        manyEuros += u8"€";
    conversion(std::string(256, '\x80'), "CP1252", manyEuros);
    for (const auto* charset : {"GBK", "BIG5", "CP932"}) {
        CHECK(lib7z::text::convertToUtf8("\x81", charset).error() == lib7z::ErrorCode::DataError);
        CHECK(lib7z::text::convertToUtf8("\x81\x20", charset).error() == lib7z::ErrorCode::DataError);
    }
    CHECK(lib7z::text::convertToUtf8("\xE4\xB8", "UTF-8").error() == lib7z::ErrorCode::DataError);
    CHECK(lib7z::text::convertToUtf8("", "CP99999").error() == lib7z::ErrorCode::Unsupported);
    const auto output = std::filesystem::u8path(argv[1]);
    legacyZip(output / "gbk", "\xB2\xE2\xCA\xD4\xCE\xC4\xB5\xB5.txt", u8"测试文档.txt", "GBK", "CP936");
    legacyZip(output / "big5", "\xB4\xFA\xB8\xD5.txt", u8"測試.txt", "BIG5", "CP950");
    legacyZip(output / "sjis", "\x83\x65\x83\x58\x83\x67.txt", u8"テスト.txt", "SHIFT-JIS", "CP932");
    if (!failures)
        std::puts("Encoding conversion, archive names and extraction passed");
    return failures ? 1 : 0;
}
