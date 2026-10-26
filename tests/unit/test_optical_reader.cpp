// Real optical image bytes, partial I/O, errors and ISO writer reuse.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <filesystem>
#include <stdexcept>
using namespace lib7z;
#define REQUIRE(value)                        \
    do {                                      \
        if (!(value))                         \
            throw std::runtime_error(#value); \
    } while (0)
class ShortInput : public io::RandomAccessReader {
    io::MemoryReader _reader;
    bool& _fail;

  public:
    ShortInput(const std::vector<Byte>& bytes, bool& fail) : _reader(bytes), _fail(fail) {}
    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        return _reader.read(bytes, std::min<SizeT>(size, 127));
    }
    auto readAt(UInt64 offset, Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (_fail)
            return ErrorCode::ReadError;
        return _reader.readAt(offset, bytes, std::min<SizeT>(size, 127));
    }
    auto seek(Int64 offset, io::SeekOrigin origin) -> Result<UInt64> override { return _reader.seek(offset, origin); }
    auto size() -> Result<UInt64> override { return _reader.size(); }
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
    bool fail = false;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* output, Int32) -> VoidResult override {
        *output = std::make_unique<Sink>(bytes, fail);
        return {};
    }
};
class Source : public archive::IArchiveUpdateCallback {
  public:
    std::vector<std::string> names;
    std::vector<Byte> data{'o', 'p', 't', 'i', 'c', 'a', 'l'};
    auto getUpdateItemInfo(UInt32, Int32* nd, Int32* np, UInt32* old) -> VoidResult override {
        *nd = *np = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getArchiveName(UInt32 i, std::string* name) -> VoidResult override {
        *name = names[i];
        return {};
    }
    auto getStream(UInt32, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        *input = std::make_unique<io::MemoryReader>(data);
        return {};
    }
};
int main(int count, char** args) {
    if (count != 2)
        return 1;
    try {
        for (const char* name :
             {"iso-plain.iso.xz", "iso-multi.iso.xz", "iso-joliet.iso.xz", "iso-rockridge.iso.xz", "iso-both.iso.xz",
              "udf-bridge.udf.xz", "udf-102.udf.xz", "udf-201.udf.xz", "udf-512.udf.xz", "udf-empty.udf.xz"}) {
            std::printf("Checking %s\n", name);
            auto path = std::filesystem::u8path(args[1]) / name;
            io::FileInStream source;
            REQUIRE(source.open(path.u8string().c_str()));
            auto decoder = core::CodecRegistry::instance().createDecoder(0x30501);
            REQUIRE(decoder);
            io::MemoryWriter decoded;
            REQUIRE(decoder->code(source, decoded, std::nullopt, std::nullopt, nullptr));
            auto bytes = decoded.takeBuffer();
            bool fail = false;
            auto reader =
                core::ArchiveRegistry::instance().createReader(std::string(name).find("udf-") == 0 ? "Udf" : "Iso");
            REQUIRE(reader);
            REQUIRE(reader->open(std::make_unique<ShortInput>(bytes, fail)));
            UInt32 target = UINT32_MAX;
            for (UInt32 i = 0; i < reader->numItems(); ++i) {
                auto item = reader->item(i);
                REQUIRE(item);
                if (item.value().name == "LARGE.BIN" || item.value().name == "payload/LARGE.BIN")
                    target = i;
            }
            if (std::string(name) != "udf-empty.udf.xz") {
                REQUIRE(target != UINT32_MAX);
                fail = true;
                auto failure = reader->extract(&target, 1, 1, nullptr);
                REQUIRE(!failure && failure.error() == ErrorCode::ReadError);
                fail = false;
                Capture output;
                REQUIRE(reader->extract(&target, 1, 0, &output));
                REQUIRE(output.bytes.size() == 1400123);
                for (SizeT i = 0; i < output.bytes.size(); ++i)
                    REQUIRE(output.bytes[i] == Byte((i * 31 + i / 8192) % 256));
                Capture broken;
                broken.fail = true;
                failure = reader->extract(&target, 1, 0, &broken);
                REQUIRE(!failure && failure.error() == ErrorCode::WriteError);
                REQUIRE(reader->extract(&target, 1, 1, nullptr));
                REQUIRE(!reader->extract(nullptr, 1, 1, nullptr));
            }
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            reader->close();
            REQUIRE(!reader->item(0));
            REQUIRE(!reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            fail = true;
            auto failure = reader->open(std::make_unique<ShortInput>(bytes, fail));
            REQUIRE(!failure && failure.error() == ErrorCode::ReadError);
            REQUIRE(reader->numItems() == 0);
            fail = false;
            REQUIRE(reader->open(std::make_unique<ShortInput>(bytes, fail)));
            reader->close();
        }
        auto writer = core::ArchiveRegistry::instance().createWriter("Iso");
        auto reader = core::ArchiveRegistry::instance().createReader("Iso");
        REQUIRE(writer && reader);
        for (const char* name : {"first.txt", "next.txt"}) {
            Source callback;
            callback.names = {name};
            std::vector<Byte> image;
            REQUIRE(writer->updateItems(std::make_unique<Sink>(image), 1, &callback));
            REQUIRE(reader->open(std::make_unique<io::MemoryReader>(image)));
            REQUIRE(reader->numItems() == 1);
            REQUIRE(reader->item(0).value().name == name);
            Capture output;
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 0, &output));
            REQUIRE(output.bytes == callback.data);
            reader->close();
        }
        std::vector<Byte> empty;
        REQUIRE(writer->updateItems(std::make_unique<Sink>(empty), 0, nullptr));
        REQUIRE(reader->open(std::make_unique<io::MemoryReader>(empty)));
        REQUIRE(reader->numItems() == 0);
        reader->close();
        Source collision;
        collision.names = {"same", "same/child"};
        std::vector<Byte> image;
        REQUIRE(!writer->updateItems(std::make_unique<Sink>(image), 2, &collision));
        REQUIRE(image.empty());
        Source callback;
        callback.names = {"test.txt"};
        auto failure = writer->updateItems(std::make_unique<Sink>(image, true), 1, &callback);
        REQUIRE(!failure && failure.error() == ErrorCode::WriteError);
        std::puts("Optical real bytes, partial I/O, errors, ISO writer reuse/empty/collision passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
