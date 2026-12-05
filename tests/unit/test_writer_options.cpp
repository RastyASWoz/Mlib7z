// Ordinary C++ callers can control archive methods, solid grouping and ZIP crypto.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <future>
#include <map>
#include <stdexcept>
#include <thread>
using namespace lib7z;
#define REQUIRE(value)                                                                           \
    do {                                                                                         \
        if (!(value))                                                                            \
            throw std::runtime_error(std::string(#value) + " line " + std::to_string(__LINE__)); \
    } while (0)
class Sink : public io::SequentialWriter {
    std::vector<Byte>& _bytes;

  public:
    explicit Sink(std::vector<Byte>& bytes) : _bytes(bytes) {}
    auto write(const Byte* bytes, SizeT size) -> Result<SizeT> override {
        size = std::min<SizeT>(size, 97);
        _bytes.insert(_bytes.end(), bytes, bytes + size);
        return size;
    }
};
class Inputs : public archive::IArchiveUpdateCallback {
  public:
    const std::vector<std::string> names = {"first.bin", "empty.txt", "folder", "folder/second.bin"};
    std::vector<std::vector<Byte>> bytes = {std::vector<Byte>(67001, Byte('A')), {}, {}, std::vector<Byte>(18037)};
    Inputs() {
        for (SizeT i = 0; i < bytes[3].size(); ++i)
            bytes[3][i] = Byte(i);
    }
    auto getUpdateItemInfo(UInt32, Int32* data, Int32* props, UInt32* old) -> VoidResult override {
        *data = *props = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getStream(UInt32 i, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        if (i != 2)
            *input = std::make_unique<io::MemoryReader>(bytes.at(i));
        return {};
    }
    auto getArchiveName(UInt32 i, std::string* name) -> VoidResult override {
        *name = names.at(i);
        return {};
    }
};
class Capture : public archive::IArchiveExtractCallback {
  public:
    std::vector<Byte> bytes;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* output, Int32) -> VoidResult override {
        *output = std::make_unique<Sink>(bytes);
        return {};
    }
    auto setOperationResult(Int32 code) -> VoidResult override {
        REQUIRE(code == 0);
        return {};
    }
};
class GatedZipReader : public io::SequentialReader {
    io::MemoryReader _input;
    std::future<void> _ready;

  public:
    GatedZipReader(const std::vector<Byte>& bytes, std::future<void> ready) : _input(bytes), _ready(std::move(ready)) {}

    auto read(Byte* data, SizeT size) -> Result<SizeT> override {
        if (_ready.wait_for(std::chrono::seconds(5)) != std::future_status::ready)
            return ErrorCode::Fail;
        return _input.read(data, size);
    }
};

class ParallelZipInputs : public Inputs {
    std::promise<void> _resume;
    const std::vector<Byte>& _output;

  public:
    bool sawOutOfOrder = false;
    UInt32 completed = 0, operationResults = 0;

    explicit ParallelZipInputs(const std::vector<Byte>& output) : _output(output) { bytes[1].assign(8192, Byte('B')); }

    auto getStream(UInt32 i, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        if (i != 0)
            return Inputs::getStream(i, input);
        *input = std::make_unique<GatedZipReader>(bytes[0], _resume.get_future());
        return {};
    }

    auto onItemProgress(UInt32 index, UInt64 itemBytes, UInt32 written, UInt64 input, UInt64 output) -> bool override {
        if (!sawOutOfOrder && input == bytes[1].size() && output > 0) {
            REQUIRE(index == 0 && itemBytes == 0 && written == 0);
            REQUIRE(_output.empty());
            sawOutOfOrder = true;
            _resume.set_value();
        }
        REQUIRE(written >= completed && written <= completed + 1);
        if (written > completed) {
            REQUIRE(index == written - 1 && itemBytes == bytes[index].size());
            REQUIRE(input == bytes[0].size() + bytes[1].size());
            REQUIRE(!_output.empty());
        }
        completed = written;
        return true;
    }

    auto setOperationResult(Int32 result) -> VoidResult override {
        REQUIRE(result == 0 && completed == operationResults + 1);
        ++operationResults;
        return {};
    }
};

static void testParallelZipProgress() {
    if (std::thread::hardware_concurrency() < 2)
        return;
    auto writer = core::ArchiveRegistry::instance().createWriter("Zip");
    REQUIRE(writer);
    const std::string names[] = {"method", "threads"};
    const PropertyValue values[] = {std::string("Deflate"), UInt32{2}};
    REQUIRE(writer->setProperties(names, values, 2));
    std::vector<Byte> output;
    ParallelZipInputs input(output);
    REQUIRE(writer->updateItems(std::make_unique<Sink>(output), 2, &input));
    REQUIRE(input.sawOutOfOrder && input.completed == 2 && input.operationResults == 2);
}

int main() {
    try {
        testParallelZipProgress();
        struct Case {
            std::string format;
            std::vector<std::string> names;
            std::vector<PropertyValue> values;
            bool password = false;
            bool plainCopy = false;
        };
        std::vector<Case> cases = {{"7z", {"method", "solid"}, {std::string("Copy"), false}, false, true},
                                   {"7z", {"m", "s"}, {std::string("LZMA2"), std::string("off")}},
                                   {"7z", {"method", "solid"}, {std::string("LZMA"), false}},
                                   {"7z",
                                    {"method", "solid", "password", "he"},
                                    {std::string("Copy"), false, std::string("test"), true},
                                    true},
                                   {"Zip", {"method"}, {std::string("Store")}},
                                   {"Zip", {"mx"}, {UInt32(0)}},
                                   {"Zip", {"method"}, {std::string("Deflate")}},
                                   {"Zip",
                                    {"method", "encryption", "password"},
                                    {std::string("Copy"), std::string("ZipCrypto"), std::string("test")},
                                    true},
                                   {"Zip",
                                    {"m", "em", "password"},
                                    {std::string("Deflate"), std::string("ZipCrypto"), std::string("test")},
                                    true},
                                   {"Zip",
                                    {"method", "encryption", "password"},
                                    {std::string("Store"), std::string("AES256"), std::string("test")},
                                    true}};
        Inputs input;
        for (auto& test : cases) {
            auto writer = core::ArchiveRegistry::instance().createWriter(test.format);
            REQUIRE(writer);
            REQUIRE(!writer->setProperties(nullptr, test.values.data(), 1));
            REQUIRE(writer->setProperties(test.names.data(), test.values.data(), (UInt32)test.names.size()));
            std::string bad = "method";
            PropertyValue invalid = std::string("unknown-method");
            auto result = writer->setProperties(&bad, &invalid, 1);
            REQUIRE(!result && result.error() == ErrorCode::Unsupported);
            std::string level = "mx";
            invalid = UInt32(10);
            REQUIRE(!writer->setProperties(&level, &invalid, 1));
            REQUIRE(!writer->updateItems(nullptr, 4, &input));
            for (unsigned repeat = 0; repeat < 2; ++repeat) {
                std::vector<Byte> bytes;
                REQUIRE(writer->updateItems(std::make_unique<Sink>(bytes), 4, &input));
                if (test.plainCopy)
                    REQUIRE(bytes.size() > 32 + input.bytes[0].size() &&
                            std::equal(input.bytes[0].begin(), input.bytes[0].end(), bytes.begin() + 32));
                auto reader = core::ArchiveRegistry::instance().createReader(test.format);
                REQUIRE(reader);
                if (test.password) {
                    std::string name = "password";
                    PropertyValue value = std::string("test");
                    REQUIRE(reader->setProperties(&name, &value, 1));
                }
                REQUIRE(reader->open(std::make_unique<io::MemoryReader>(bytes)));
                REQUIRE(reader->numItems() == 4);
                for (UInt32 i = 0; i < 4; ++i) {
                    auto item = reader->item(i);
                    REQUIRE(item);
                    std::string name = item.value().name;
                    if (!name.empty() && name.back() == '/')
                        name.pop_back();
                    auto found = std::find(input.names.begin(), input.names.end(), name);
                    REQUIRE(found != input.names.end());
                    SizeT index = (SizeT)(found - input.names.begin());
                    REQUIRE(item.value().isDir == (index == 2));
                    Capture output;
                    REQUIRE(reader->extract(&i, 1, 0, &output));
                    REQUIRE(output.bytes == input.bytes[index]);
                }
                REQUIRE(reader->extract(nullptr, UINT32_MAX, 1, nullptr));
            }
        }
        auto writer = core::ArchiveRegistry::instance().createWriter("7z");
        std::string copy = "method";
        PropertyValue value = std::string("Copy");
        REQUIRE(writer->setProperties(&copy, &value, 1));
        std::string batch[] = {"method", "mx"};
        PropertyValue values[] = {std::string("LZMA2"), UInt32(10)};
        REQUIRE(!writer->setProperties(batch, values, 2));
        std::vector<Byte> bytes;
        REQUIRE(writer->updateItems(std::make_unique<Sink>(bytes), 4, &input));
        REQUIRE(std::equal(input.bytes[0].begin(), input.bytes[0].end(), bytes.begin() + 32));
        std::puts("Writer options: direct C++ properties, 10 ordinary profiles, repeated writers, short writes and "
                  "invalid properties passed");
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
