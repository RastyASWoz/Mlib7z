// Persistent reader state, password changes and selected solid extraction.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/ConcatenatedStream.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>

using namespace lib7z;
#define REQUIRE(expression)                        \
    do {                                           \
        if (!(expression))                         \
            throw std::runtime_error(#expression); \
    } while (0)
class Destination : public io::SequentialWriter {
    std::vector<Byte>& _bytes;

  public:
    explicit Destination(std::vector<Byte>& bytes) : _bytes(bytes) {}
    auto write(const Byte* bytes, SizeT size) -> Result<SizeT> override {
        _bytes.insert(_bytes.end(), bytes, bytes + size);
        return size;
    }
};
class Capture : public archive::IArchiveExtractCallback {
  public:
    std::vector<Byte> bytes;
    unsigned streams = 0;
    bool cancelAfterWrite = false;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* output, Int32) -> VoidResult override {
        ++streams;
        *output = std::make_unique<Destination>(bytes);
        return {};
    }
    auto onProgress(const UInt64*, const UInt64*) -> bool override { return !cancelAfterWrite || bytes.empty(); }
};
class GuardedReader : public io::MemoryReader {
  public:
    bool forbidReads = false;
    explicit GuardedReader(const std::vector<Byte>& bytes) : io::MemoryReader(bytes) {}
    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (forbidReads)
            throw std::runtime_error("unexpected archive read during password update/check");
        return io::MemoryReader::read(bytes, size);
    }
};
static std::vector<Byte> readFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
// Remove password checks from the real RAR5 fixture while preserving ciphertext and MACs.
// All affected size fields in this fixture fit in one byte, before and after the edit.
static std::vector<Byte> withoutChecks(std::vector<Byte> bytes) {
    auto integer = [&](SizeT& cursor) {
        UInt64 value = 0;
        unsigned shift = 0;
        Byte byte;
        do {
            REQUIRE(cursor < bytes.size() && shift < 64);
            byte = bytes[cursor++];
            value |= UInt64(byte & 127) << shift;
            shift += 7;
        } while (byte & 128);
        return value;
    };
    for (SizeT position = 8; position < bytes.size();) {
        SizeT cursor = position + 4;
        UInt64 size = integer(cursor);
        SizeT end = cursor + (SizeT)size;
        REQUIRE(end <= bytes.size());
        UInt64 type = integer(cursor), flags = integer(cursor);
        SizeT extraOffset = cursor;
        UInt64 extra = (flags & 1) ? integer(cursor) : 0;
        UInt64 packed = (flags & 2) ? integer(cursor) : 0;
        if (type == 2) {
            SizeT recordOffset = end - (SizeT)extra;
            while (recordOffset < end) {
                cursor = recordOffset;
                UInt64 recordSize = integer(cursor);
                SizeT recordEnd = cursor + (SizeT)recordSize;
                REQUIRE(recordEnd <= end);
                if (integer(cursor) == 1) {
                    REQUIRE(integer(cursor) == 0);
                    SizeT flagsOffset = cursor;
                    REQUIRE(integer(cursor) & 1);
                    REQUIRE(size < 128 && extra < 128 && recordSize < 128 && recordSize >= 12);
                    bytes[flagsOffset] &= ~Byte(1);
                    bytes.erase(bytes.begin() + recordEnd - 12, bytes.begin() + recordEnd);
                    bytes[position + 4] -= 12;
                    bytes[extraOffset] -= 12;
                    bytes[recordOffset] -= 12;
                    end -= 12;
                    recordEnd -= 12;
                    auto crc = core::HashRegistry::instance().createHasher("CRC32");
                    REQUIRE(crc);
                    crc->init();
                    crc->update(bytes.data() + position + 4, end - position - 4);
                    crc->finalize(bytes.data() + position);
                }
                recordOffset = recordEnd;
            }
        }
        position = end + (SizeT)packed;
    }
    return bytes;
}
static auto open(archive::ArchiveReader& reader, const std::filesystem::path& path) -> VoidResult {
    auto input = std::make_unique<io::FileInStream>();
    auto result = input->open(path.u8string().c_str());
    if (!result)
        return result.error();
    return reader.open(std::move(input));
}
static auto password(archive::ArchiveReader& reader, const std::string& value) -> VoidResult {
    std::string name = "password";
    PropertyValue property = value;
    return reader.setProperties(&name, &property, 1);
}
static UInt32 branchIndex(archive::ArchiveReader& reader) {
    for (UInt32 i = 0; i < reader.numItems(); ++i) {
        auto item = reader.item(i);
        REQUIRE(item);
        if (item.value().name == "branch.bin")
            return i;
    }
    throw std::runtime_error("branch.bin missing");
}
static void selected(archive::ArchiveReader& reader, const std::vector<Byte>& expected) {
    UInt32 index = branchIndex(reader);
    Capture capture;
    REQUIRE(reader.extract(&index, 1, 0, &capture));
    REQUIRE(capture.streams == 1);
    REQUIRE(capture.bytes == expected);
}
int main(int count, char** args) {
    if (count != 3)
        return 1;
    try {
        std::filesystem::path root = std::filesystem::u8path(args[1]);
        std::vector<Byte> expected;
        for (UInt32 i = 0; i < 25000; ++i)
            for (unsigned branch = 0; branch < 2; ++branch) {
                expected.push_back((Byte)(branch ? 0xE9 : 0xE8));
                UInt32 value = i * (branch ? 7 : 11);
                for (unsigned byte = 0; byte < 4; ++byte)
                    expected.push_back((Byte)(value >> (byte * 8)));
            }
        auto reader = core::ArchiveRegistry::instance().createReader("Rar");
        REQUIRE(reader);
        std::string secret = u8"\u5BC6\u94A5\U0001F600-rar";
        for (unsigned version : {4u, 5u}) {
            REQUIRE(password(*reader, ""));
            REQUIRE(open(*reader, root / ("rar" + std::to_string(version) + "-m0.rar")));
            REQUIRE(reader->numItems() == 7);
            selected(*reader, expected);
            auto encrypted = root / ("rar" + std::to_string(version) + "-m5-solid-data.rar");
            REQUIRE(open(*reader, encrypted));
            REQUIRE(!reader->isHeaderEncrypted());
            REQUIRE(reader->numItems() == 7);
            UInt32 encryptedIndex = branchIndex(*reader);
            REQUIRE(reader->item(encryptedIndex).value().encrypted);
            auto missing = reader->extract(&encryptedIndex, 1, 1, nullptr);
            REQUIRE(!missing && missing.error() == ErrorCode::PasswordRequired);
            REQUIRE(password(*reader, "wrong-password"));
            auto wrong = reader->extract(&encryptedIndex, 1, 1, nullptr);
            REQUIRE(!wrong && wrong.error() == ErrorCode::WrongPassword);
            REQUIRE(!reader->isHeaderEncrypted());
            REQUIRE(reader->numItems() == 7);
            REQUIRE(password(*reader, secret));
            selected(*reader, expected);
            REQUIRE(password(*reader, ""));
            missing = reader->extract(nullptr, UINT32_MAX, 1, nullptr);
            REQUIRE(!missing && missing.error() == ErrorCode::PasswordRequired);
            REQUIRE(password(*reader, secret));
            selected(*reader, expected);
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            REQUIRE(!reader->extract(nullptr, 1, 1, nullptr));
            Capture cancelled;
            cancelled.cancelAfterWrite = true;
            auto aborted = reader->extract(&encryptedIndex, 1, 0, &cancelled);
            REQUIRE(!aborted && aborted.error() == ErrorCode::ProgressAbort);
            selected(*reader, expected);

            REQUIRE(password(*reader, ""));
            auto headers = root / ("rar" + std::to_string(version) + "-m5-solid-headers.rar");
            missing = open(*reader, headers);
            REQUIRE(!missing && missing.error() == ErrorCode::PasswordRequired);
            REQUIRE(reader->isHeaderEncrypted());
            REQUIRE(reader->numItems() == 0);
            REQUIRE(!reader->item(0));
            for (const auto& attempt : {"wrong-password", "another-wrong-password", ""}) {
                wrong = reader->unlock(attempt);
                REQUIRE(!wrong &&
                        wrong.error() == (attempt[0] ? ErrorCode::WrongPassword : ErrorCode::PasswordRequired));
                REQUIRE(reader->isHeaderEncrypted());
                REQUIRE(reader->numItems() == 0);
            }
            REQUIRE(reader->unlock(secret));
            REQUIRE(!reader->isHeaderEncrypted());
            REQUIRE(reader->numItems() == 7);
            selected(*reader, expected);
            reader->close();
            REQUIRE(!reader->isHeaderEncrypted());
            REQUIRE(reader->numItems() == 0);
            REQUIRE(!reader->extract(nullptr, UINT32_MAX, 1, nullptr));
        }
        for (bool noCheck : {false, true}) {
            auto bytes = readFile(root / "rar5-m5-solid-data.rar");
            if (noCheck)
                bytes = withoutChecks(std::move(bytes));
            REQUIRE(password(*reader, ""));
            auto input = std::make_unique<GuardedReader>(bytes);
            auto* guard = input.get();
            REQUIRE(reader->open(std::move(input)));
            UInt32 index = branchIndex(*reader);
            guard->forbidReads = true;
            REQUIRE(password(*reader, "wrong-password"));
            REQUIRE(reader->numItems() == 7);
            if (noCheck)
                guard->forbidReads = false;
            auto result = reader->extract(&index, 1, 1, nullptr);
            REQUIRE(!result && result.error() == ErrorCode::WrongPassword);
            guard->forbidReads = true;
            REQUIRE(password(*reader, secret));
            guard->forbidReads = false;
            selected(*reader, expected);
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            reader->close();
        }
        REQUIRE(open(*reader, root / "rar5-blake-encrypted.rar"));
        selected(*reader, expected);
        REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
        Byte broken[8] = {0};
        REQUIRE(!reader->open(std::make_unique<io::MemoryReader>(broken, sizeof(broken))));
        REQUIRE(open(*reader, root / "rar5-m5-solid.rar"));
        selected(*reader, expected);
        auto volumes = std::make_unique<io::ConcatenatedReader>();
        auto advanced = std::filesystem::u8path(args[2]);
        for (unsigned number = 1; number <= 3; ++number) {
            auto input = std::make_unique<io::FileInStream>();
            auto path = advanced / "rar5-solid" / ("archive.part" + std::to_string(number) + ".rar");
            REQUIRE(input->open(path.u8string().c_str()));
            REQUIRE(volumes->append(std::move(input)));
        }
        REQUIRE(reader->open(std::move(volumes)));
        expected.clear();
        for (UInt32 i = 0; i < 50000; ++i) {
            expected.push_back(0xE8);
            UInt32 value = i * 11;
            for (unsigned byte = 0; byte < 4; ++byte)
                expected.push_back((Byte)(value >> (byte * 8)));
        }
        UInt32 index = branchIndex(*reader);
        Capture cancelled;
        cancelled.cancelAfterWrite = true;
        auto result = reader->extract(&index, 1, 0, &cancelled);
        REQUIRE(!result && result.error() == ErrorCode::ProgressAbort);
        REQUIRE(!cancelled.bytes.empty() && cancelled.bytes.size() < expected.size());
        selected(*reader, expected);
        for (unsigned version : {4u, 5u}) {
            for (const auto* mode : {"data", "headers"}) {
                auto encryptedVolumes = std::make_unique<io::ConcatenatedReader>();
                for (unsigned number = 1; number <= 3; ++number) {
                    auto input = std::make_unique<io::FileInStream>();
                    auto path = advanced / ("rar" + std::to_string(version) + "-solid-" + mode) /
                                ("archive.part" + std::to_string(number) + ".rar");
                    REQUIRE(input->open(path.u8string().c_str()));
                    REQUIRE(encryptedVolumes->append(std::move(input)));
                }
                REQUIRE(password(*reader, ""));
                auto opened = reader->open(std::move(encryptedVolumes));
                if (std::string(mode) == "headers") {
                    REQUIRE(!opened && opened.error() == ErrorCode::PasswordRequired);
                    REQUIRE(reader->isHeaderEncrypted());
                } else {
                    REQUIRE(opened && !reader->isHeaderEncrypted());
                    auto missing = reader->extract(nullptr, UINT32_MAX, 1, nullptr);
                    REQUIRE(!missing && missing.error() == ErrorCode::PasswordRequired);
                }
                REQUIRE(reader->unlock(secret));
                selected(*reader, expected);
                REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
                reader->close();
            }
        }
        std::puts("RAR reader state / password invalidation / selected solid extraction passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
