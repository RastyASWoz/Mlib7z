// Ar/CPIO/RPM real bytes, partial I/O, integrity and writer lifecycle.
#include "lib7z/core/ArchiveRegistry.h"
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
        return _source.read(bytes, std::min<SizeT>(size, 127));
    }
    auto readAt(UInt64 offset, Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (_fail)
            return ErrorCode::ReadError;
        return _source.readAt(offset, bytes, std::min<SizeT>(size, 127));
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
    bool fail = false;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* stream, Int32) -> VoidResult override {
        *stream = std::make_unique<Sink>(bytes, fail);
        return {};
    }
};
class Source : public archive::IArchiveUpdateCallback {
  public:
    std::string name = "test.txt";
    bool fail = false;
    std::vector<Byte> bytes{'u', 'n', 'i', 'x'};
    auto getUpdateItemInfo(UInt32, Int32* nd, Int32* np, UInt32* old) -> VoidResult override {
        *nd = *np = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getArchiveName(UInt32, std::string* out) -> VoidResult override {
        *out = name;
        return {};
    }
    auto getStream(UInt32, std::unique_ptr<io::SequentialReader>* stream) -> VoidResult override {
        if (fail)
            return ErrorCode::ReadError;
        *stream = std::make_unique<io::MemoryReader>(bytes);
        return {};
    }
};
static auto unpack(const char* format, const std::vector<Byte>& data) -> std::vector<Byte> {
    auto reader = core::ArchiveRegistry::instance().createReader(format);
    REQUIRE(reader);
    REQUIRE(reader->open(std::make_unique<io::MemoryReader>(data)));
    Capture capture;
    REQUIRE(reader->extract(nullptr, UINT32_MAX, 0, &capture));
    return capture.bytes;
}
static auto headerEnd(const std::vector<Byte>& data, SizeT start) -> SizeT {
    return start + 16 + SizeT(GetBe32(data.data() + start + 8)) * 16 + GetBe32(data.data() + start + 12);
}
int main(int count, char** args) {
    if (count != 2)
        return 1;
    try {
        for (const char* file : {"gnu.ar", "bsd.ar", "newc.cpio", "crc.cpio", "odc.cpio", "bin.cpio", "bin-be.cpio",
                                 "gzip.rpm", "bzip2.rpm", "xz.rpm", "zstd.rpm"}) {
            std::printf("Checking %s\n", file);
            std::string name = file;
            const char* format = name.find(".rpm") != std::string::npos  ? "Rpm"
                                 : name.find(".ar") != std::string::npos ? "Ar"
                                                                         : "Cpio";
            io::FileInStream source;
            auto path = std::filesystem::u8path(args[1]) / file;
            REQUIRE(source.open(path.u8string().c_str()));
            auto length = source.size();
            REQUIRE(length);
            std::vector<Byte> data((SizeT)length.value());
            REQUIRE(source.readExact(data.data(), data.size()));
            bool fail = false;
            auto reader = core::ArchiveRegistry::instance().createReader(format);
            REQUIRE(reader);
            REQUIRE(reader->open(std::make_unique<Input>(data, fail)));
            UInt32 target = UINT32_MAX;
            for (UInt32 i = 0; i < reader->numItems(); ++i) {
                auto item = reader->item(i);
                REQUIRE(item);
                if (std::string(format) == "Rpm" || item.value().name == "large.bin")
                    target = i;
            }
            REQUIRE(target != UINT32_MAX);
            fail = true;
            auto failure = reader->extract(&target, 1, 1, nullptr);
            REQUIRE(!failure && failure.error() == ErrorCode::ReadError);
            fail = false;
            Capture capture;
            REQUIRE(reader->extract(&target, 1, 0, &capture));
            if (std::string(format) == "Rpm") {
                SizeT start = headerEnd(data, (headerEnd(data, 96) + 7) & ~SizeT(7));
                REQUIRE(capture.bytes == std::vector<Byte>(data.begin() + start, data.end()));
            } else {
                REQUIRE(capture.bytes.size() == 1400123);
                auto metadata = reader->item(target);
                REQUIRE(metadata && metadata.value().mTime && metadata.value().mTime->year == 2020 &&
                        metadata.value().mTime->month == 9 && metadata.value().mTime->day == 13);
                REQUIRE(metadata.value().posixAttrib && (*metadata.value().posixAttrib & 0170000) == 0100000);
                for (SizeT i = 0; i < capture.bytes.size(); ++i)
                    REQUIRE(capture.bytes[i] == Byte((i * 31 + i / 8192) % 256));
            }
            Capture broken;
            broken.fail = true;
            failure = reader->extract(&target, 1, 0, &broken);
            REQUIRE(!failure && failure.error() == ErrorCode::WriteError);
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            REQUIRE(!reader->extract(nullptr, 1, 1, nullptr));
            reader->close();
            REQUIRE(!reader->item(0));
            REQUIRE(!reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            fail = true;
            failure = reader->open(std::make_unique<Input>(data, fail));
            REQUIRE(!failure && failure.error() == ErrorCode::ReadError);
            REQUIRE(reader->numItems() == 0);
            fail = false;
            REQUIRE(reader->open(std::make_unique<Input>(data, fail)));
            reader->close();
        }
        for (const char* format : {"Ar", "Cpio", "Rpm"}) {
            auto writer = core::ArchiveRegistry::instance().createWriter(format);
            REQUIRE(writer);
            for (const char* name : {"first.txt", "second.txt"}) {
                Source callback;
                callback.name = name;
                std::vector<Byte> output;
                REQUIRE(writer->updateItems(std::make_unique<Sink>(output), 1, &callback));
                auto reader = core::ArchiveRegistry::instance().createReader(format);
                REQUIRE(reader->open(std::make_unique<io::MemoryReader>(output)));
                REQUIRE(reader->numItems() == 1);
                REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
                if (std::string(format) == "Rpm") {
                    auto payload = unpack("Rpm", output);
                    auto cpio = unpack("GZip", payload);
                    auto inner = core::ArchiveRegistry::instance().createReader("Cpio");
                    REQUIRE(inner->open(std::make_unique<io::MemoryReader>(cpio)));
                    REQUIRE(inner->numItems() == 1 && inner->item(0).value().name == name);
                    REQUIRE(unpack("Cpio", cpio) == callback.bytes);
                } else
                    REQUIRE(unpack(format, output) == callback.bytes);
            }
            std::vector<Byte> empty;
            REQUIRE(writer->updateItems(std::make_unique<Sink>(empty), 0, nullptr));
            auto reader = core::ArchiveRegistry::instance().createReader(format);
            REQUIRE(reader->open(std::make_unique<io::MemoryReader>(empty)));
            REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            Source failed;
            failed.fail = true;
            std::vector<Byte> output;
            auto error = writer->updateItems(std::make_unique<Sink>(output), 1, &failed);
            REQUIRE(!error && error.error() == ErrorCode::ReadError);
            REQUIRE(output.empty());
            failed.fail = false;
            error = writer->updateItems(std::make_unique<Sink>(output, true), 1, &failed);
            REQUIRE(!error && error.error() == ErrorCode::WriteError);
        }
        std::puts("Unix readers/writers, real bytes, integrity, partial I/O and lifecycle passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
