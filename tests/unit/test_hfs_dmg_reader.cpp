// HFS+ / UDIF independent payload, forks, short I/O and Reader lifecycle.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"

#include "CpuArch.h"

#include <cstdio>
#include <filesystem>
#include <stdexcept>
using namespace lib7z;
#define REQUIRE(value)                        \
    do {                                      \
        if (!(value))                         \
            throw std::runtime_error(#value); \
    } while (0)
class Input : public io::RandomAccessReader {
    io::MemoryReader _source;
    bool& _fail;

  public:
    Input(const std::vector<Byte>& bytes, bool& fail) : _source(bytes), _fail(fail) {}
    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        return _source.read(bytes, std::min<SizeT>(size, 7));
    }
    auto readAt(UInt64 offset, Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (_fail)
            return ErrorCode::ReadError;
        return _source.readAt(offset, bytes, std::min<SizeT>(size, 7));
    }
    auto seek(Int64 offset, io::SeekOrigin origin) -> Result<UInt64> override { return _source.seek(offset, origin); }
    auto size() -> Result<UInt64> override { return _source.size(); }
};
class Sink : public io::SequentialWriter {
    std::vector<Byte>& _bytes;
    bool _fail;

  public:
    Sink(std::vector<Byte>& bytes, bool fail = false) : _bytes(bytes), _fail(fail) {}
    auto write(const Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (_fail)
            return ErrorCode::WriteError;
        SizeT count = std::min<SizeT>(size, 3);
        _bytes.insert(_bytes.end(), bytes, bytes + count);
        return count;
    }
};
class Capture : public archive::IArchiveExtractCallback {
  public:
    std::vector<Byte> bytes;
    bool fail = false, skip = false, abort = false;
    unsigned results = 0;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* out, Int32) -> VoidResult override {
        if (!skip)
            *out = std::make_unique<Sink>(bytes, fail);
        return {};
    }
    auto setOperationResult(Int32 result) -> VoidResult override {
        REQUIRE(result == 0);
        ++results;
        return {};
    }
    auto onProgress(const UInt64*, const UInt64*) -> bool override { return !abort; }
};
static auto load(const std::filesystem::path& path) -> std::vector<Byte> {
    io::FileInStream file;
    REQUIRE(file.open(path.u8string().c_str()));
    auto size = file.size();
    REQUIRE(size);
    std::vector<Byte> bytes((SizeT)size.value());
    REQUIRE(file.readExact(bytes.data(), bytes.size()));
    return bytes;
}
int main(int argc, char** argv) {
    if (argc != 2)
        return 1;
    try {
        auto fixtures = std::filesystem::u8path(argv[1]);
        unsigned samples = 0;
        for (const auto& entry : std::filesystem::directory_iterator(fixtures)) {
            auto ext = entry.path().extension().string();
            if (ext != ".hfs" && ext != ".dmg")
                continue;
            bool hfs = ext == ".hfs";
            auto bytes = load(entry.path());
            auto reader = core::ArchiveRegistry::instance().createReader(hfs ? "HFS" : "Dmg");
            REQUIRE(reader);
            REQUIRE(reader->numItems() == 0 && !reader->item(0));
            bool fail = false;
            REQUIRE(reader->open(std::make_unique<Input>(bytes, fail)));
            if (entry.path().filename() == "empty.hfs") {
                REQUIRE(reader->numItems() == 1 && reader->item(0).value().isDir);
                REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
                reader->close();
                ++samples;
                continue;
            }
            UInt32 target = UINT32_MAX, overflow = UINT32_MAX, resource = UINT32_MAX;
            bool old = false, unicode = false;
            for (UInt32 i = 0; i < reader->numItems(); ++i) {
                auto item = reader->item(i);
                REQUIRE(item);
                if (item.value().name == (hfs ? "MlibPlus/large.bin" : "0.hfs") ||
                    (!hfs && item.value().name == "0.free"))
                    target = i;
                if (hfs && item.value().name == "MlibPlus/overflow.bin")
                    overflow = i;
                if (hfs && item.value().isAltStream)
                    resource = i;
                if (hfs && item.value().name == "MlibPlus/old.txt") {
                    old = true;
                    REQUIRE(item.value().mTime && item.value().mTime->year == 1904);
                }
                if (hfs && item.value().name.find("unicode-") != std::string::npos)
                    unicode = true;
            }
            REQUIRE(target != UINT32_MAX);
            std::vector<Byte> expected;
            if (hfs) {
                expected.resize(1400123);
                for (SizeT i = 0; i < expected.size(); ++i)
                    expected[i] = Byte((i * 31 + i / 8192) % 256);
                REQUIRE(old && unicode && overflow != UINT32_MAX && resource != UINT32_MAX);
            } else
                expected = load(fixtures / (entry.path().filename() == "adc.dmg" ? "adc.raw" : "plus.hfs"));
            fail = true;
            auto result = reader->extract(&target, 1, 1, nullptr);
            REQUIRE(!result && result.error() == ErrorCode::ReadError);
            fail = false;
            Capture capture;
            REQUIRE(reader->extract(&target, 1, 0, &capture));
            REQUIRE(capture.bytes == expected && capture.results == 1);
            Capture broken;
            broken.fail = true;
            result = reader->extract(&target, 1, 0, &broken);
            REQUIRE(!result && result.error() == ErrorCode::WriteError);
            if (hfs) {
                Capture scatter;
                REQUIRE(reader->extract(&overflow, 1, 0, &scatter));
                REQUIRE(scatter.bytes == expected);
                Capture fork;
                REQUIRE(reader->extract(&resource, 1, 0, &fork));
                std::string source;
                for (unsigned i = 0; i < 31; ++i)
                    source += "resource fork bytes";
                REQUIRE(fork.bytes == std::vector<Byte>(source.begin(), source.end()));
            }
            Capture skipped;
            skipped.skip = true;
            REQUIRE(reader->extract(&target, 1, 0, &skipped));
            REQUIRE(skipped.bytes.empty());
            Capture abort;
            abort.abort = true;
            result = reader->extract(nullptr, UINT32_MAX, 1, &abort);
            REQUIRE(!result && result.error() == ErrorCode::ProgressAbort);
            UInt32 invalid[] = {0, reader->numItems()};
            Capture noOutput;
            REQUIRE(!reader->extract(invalid, 2, 0, &noOutput));
            REQUIRE(noOutput.bytes.empty());
            REQUIRE(reader->extract(nullptr, 0, 1, nullptr));
            REQUIRE(!reader->extract(nullptr, 1, 1, nullptr));
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            fail = true;
            result = reader->open(std::make_unique<Input>(bytes, fail));
            REQUIRE(!result && result.error() == ErrorCode::ReadError);
            REQUIRE(reader->numItems() == 0 && !reader->item(0));
            fail = false;
            REQUIRE(reader->open(std::make_unique<Input>(bytes, fail)));
            REQUIRE(!reader->open(std::make_unique<io::MemoryReader>(std::vector<Byte>{0})));
            REQUIRE(reader->numItems() == 0 && !reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            REQUIRE(reader->open(std::make_unique<Input>(bytes, fail)));
            reader->close();
            reader->close();
            REQUIRE(reader->numItems() == 0 && !reader->item(0));
            REQUIRE(!reader->open(nullptr));
            ++samples;
        }
        REQUIRE(samples == 11);
        REQUIRE(!core::ArchiveRegistry::instance().createWriter("HFS"));
        REQUIRE(!core::ArchiveRegistry::instance().createWriter("Dmg"));
        std::puts("HFS/DMG: 11 images, raw bytes, overflow/resource forks, short I/O and lifecycle passed");
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
