// Persistent reader state, password changes and selected solid extraction.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/ConcatenatedStream.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <filesystem>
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
            REQUIRE(!open(*reader, encrypted));
            REQUIRE(reader->numItems() == 0);
            REQUIRE(password(*reader, secret));
            selected(*reader, expected);
            auto wrong = password(*reader, "wrong-password");
            (void)wrong;
            REQUIRE(!reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            REQUIRE(password(*reader, secret));
            selected(*reader, expected);
            REQUIRE(!reader->extract(nullptr, 1, 1, nullptr));
            reader->close();
            REQUIRE(reader->numItems() == 0);
            REQUIRE(!reader->extract(nullptr, UINT32_MAX, 1, nullptr));
        }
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
        std::puts("RAR reader state / password invalidation / selected solid extraction passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
