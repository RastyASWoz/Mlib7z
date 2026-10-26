// Framed LZFSE: independent payloads, strict completion, reset and short I/O.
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
class Input : public io::SequentialReader {
    io::MemoryReader _source;

  public:
    bool fail = false;
    explicit Input(const std::vector<Byte>& bytes) : _source(bytes) {}
    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (fail)
            return ErrorCode::ReadError;
        return _source.read(bytes, std::min<SizeT>(size, 7));
    }
};
class Sink : public io::SequentialWriter {
  public:
    std::vector<Byte> bytes;
    bool fail = false;
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        if (fail)
            return ErrorCode::WriteError;
        SizeT count = std::min<SizeT>(size, 97);
        bytes.insert(bytes.end(), data, data + count);
        return count;
    }
};
class Progress : public codec::IProgress {
  public:
    unsigned calls = 0, stop = 0;
    auto onProgress(const UInt64*, const UInt64*) -> bool override { return ++calls < stop; }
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
        auto root = std::filesystem::u8path(argv[1]);
        auto decoder = core::CodecRegistry::instance().createDecoder(0x40207);
        REQUIRE(decoder);
        REQUIRE(!core::CodecRegistry::instance().createEncoder(0x40207));
        REQUIRE(decoder->setDecoderProperties(nullptr, 0));
        Byte property = 0;
        REQUIRE(!decoder->setDecoderProperties(&property, 1));
        unsigned samples = 0;
        auto reject = [&](const std::vector<Byte>& bytes) {
            Input input(bytes);
            Sink sink;
            auto result = decoder->code(input, sink, bytes.size(), {});
            REQUIRE(!result);
            REQUIRE(sink.bytes.empty());
            REQUIRE(decoder->processedInputSize().value() == 0);
        };
        for (const auto& entry : std::filesystem::directory_iterator(root)) {
            if (entry.path().extension() != ".lzfse")
                continue;
            std::printf("sample %s\n", entry.path().filename().string().c_str());
            auto bytes = load(entry.path()),
                 expected = load(root / "expected" / (entry.path().stem().string() + ".bin"));
            for (bool known : {true, false}) {
                Input input(bytes);
                Sink output;
                auto result = decoder->code(input, output, known ? std::optional<UInt64>(bytes.size()) : std::nullopt,
                                            known ? std::optional<UInt64>(expected.size()) : std::nullopt);
                if (!result)
                    std::fprintf(stderr, "decode error %d\n", (int)result.error());
                REQUIRE(result);
                REQUIRE(output.bytes == expected);
                REQUIRE(decoder->processedInputSize().value() == bytes.size());
            }
            Input wrong(bytes);
            Sink noOutput;
            REQUIRE(!decoder->code(wrong, noOutput, bytes.size(), expected.size() + 1));
            REQUIRE(noOutput.bytes.empty());
            auto bad = bytes;
            bad.pop_back();
            reject(bad);
            bad = bytes;
            bad.push_back(0);
            reject(bad);
            bad = bytes;
            bad.insert(bad.end(), {'b', 'v', 'x', '$'});
            reject(bad);
            bad = bytes;
            bad.resize(std::min<SizeT>(bad.size(), 11));
            reject(bad);
            Input broken(bytes);
            broken.fail = true;
            Sink sink;
            auto result = decoder->code(broken, sink, bytes.size(), expected.size());
            REQUIRE(!result && result.error() == ErrorCode::ReadError);
            Input unknown(bytes);
            unknown.fail = true;
            result = decoder->code(unknown, sink, {}, {});
            REQUIRE(!result && result.error() == ErrorCode::ReadError);
            if (!expected.empty()) {
                Input good(bytes);
                Sink failed;
                failed.fail = true;
                result = decoder->code(good, failed, bytes.size(), expected.size());
                REQUIRE(!result && result.error() == ErrorCode::WriteError);
            }
            for (unsigned stop : {1u, 2u, 3u}) {
                Input input(bytes);
                Sink output;
                Progress abort;
                abort.stop = stop;
                result = decoder->code(input, output, bytes.size(), expected.size(), &abort);
                REQUIRE(!result && result.error() == ErrorCode::ProgressAbort);
                REQUIRE(output.bytes.empty());
            }
            ++samples;
        }
        REQUIRE(samples == 10);
        std::vector<Byte> eos = {'b', 'v', 'x', '$'};
        Input empty(eos);
        Sink emptyOut;
        REQUIRE(decoder->code(empty, emptyOut, eos.size(), UInt64(0)));
        REQUIRE(emptyOut.bytes.empty());
        reject({});
        reject({'b', 'v', 'x', '?'});
        auto v2 = load(root / "v2.lzfse"), v1 = load(root / "v1.lzfse"), lzvn = load(root / "lzvn.lzfse");
        for (auto bytes : {v2, v1, lzvn}) {
            UInt32 size = GetUi32(bytes.data() + 4);
            SetUi32(bytes.data() + 4, size - 1);
            reject(bytes);
            SetUi32(bytes.data() + 4, size + 1);
            reject(bytes);
            SetUi32(bytes.data() + 4, 0xffffffff);
            reject(bytes);
        }
        for (UInt32 size : {0u, 31u, 753u, 0xffffffffu}) {
            auto bad = v2;
            SetUi32(bad.data() + 24, size);
            reject(bad);
        }
        auto missing = v2;
        UInt32 header = GetUi32(v2.data() + 24);
        missing.erase(missing.begin() + 32, missing.begin() + header);
        SetUi32(missing.data() + 24, 32);
        reject(missing);
        for (SizeT offset : {SizeT(12), SizeT(16), SizeT(20), SizeT(24)}) {
            auto bad = v1;
            SetUi32(bad.data() + offset, 0xffffffff);
            reject(bad);
        }
        auto frequency = v1;
        SetUi16(frequency.data() + 50, 1);
        reject(frequency); // partial, non-normalized L table
        auto literalCount = v1;
        SetUi32(literalCount.data() + 12, 3);
        reject(literalCount);
        Input input(v2);
        Sink output;
        auto result = decoder->code(input, output, (UInt64(256) << 20) + 1, {});
        REQUIRE(!result && result.error() == ErrorCode::Unsupported);
        REQUIRE(output.bytes.empty());
        Input overOutput(v2);
        result = decoder->code(overOutput, output, {}, (UInt64(256) << 20) + 1);
        REQUIRE(!result && result.error() == ErrorCode::Unsupported);
        REQUIRE(output.bytes.empty());
        Input partial(v2);
        Sink partialOutput;
        Progress afterWrite;
        afterWrite.stop = 4;
        result = decoder->code(partial, partialOutput, v2.size(), UInt64(131072), &afterWrite);
        REQUIRE(!result && result.error() == ErrorCode::ProgressAbort);
        REQUIRE(partialOutput.bytes.size() == 65536);
        Input fresh(v2);
        REQUIRE(decoder->code(fresh, output, v2.size(), UInt64(131072)));
        REQUIRE(output.bytes.size() == 131072);
        std::puts("LZFSE: 10 frames, known/unknown sizes, short I/O, invalid headers, reset and cancellation passed");
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
