// Smoke test for Phase 2 stream abstractions
// Links against lib7z_core — no duplicate definitions
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/Stream.h"
#include "lib7z/io/SubStream.h"

#include <cstdio>
#include <cstring>
#include <vector>

static int g_failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            g_failures++;                                                          \
        }                                                                          \
    } while (0)

static void test_memory_stream() {
    lib7z::io::MemoryWriter writer;
    const char* testStr = "Hello, 7z Stream Layer!";
    lib7z::SizeT len = static_cast<lib7z::SizeT>(std::strlen(testStr));
    auto wResult = writer.write(reinterpret_cast<const lib7z::Byte*>(testStr), len);
    CHECK(wResult.has_value());
    CHECK(wResult.value() == len);
    CHECK(writer.size() == len);

    lib7z::io::MemoryReader reader(writer.buffer());
    std::vector<lib7z::Byte> buf(len + 1);
    auto rResult = reader.read(buf.data(), len);
    CHECK(rResult.has_value());
    CHECK(rResult.value() == len);
    buf[len] = 0;
    CHECK(std::strcmp(reinterpret_cast<const char*>(buf.data()), testStr) == 0);

    // seek + readExact
    auto seekResult = reader.seek(0, lib7z::io::SeekOrigin::Set);
    CHECK(seekResult.has_value());
    auto exactResult = reader.readExact(buf.data(), len);
    CHECK(exactResult.has_value());

    std::printf("  test_memory_stream PASSED\n");
}

static void test_sub_reader() {
    lib7z::Byte data[100];
    for (int i = 0; i < 100; i++)
        data[i] = static_cast<lib7z::Byte>(i);
    lib7z::io::MemoryReader parent(data, 100);
    lib7z::io::SubReader sub(parent, 10, 20);

    auto sz = sub.size();
    CHECK(sz.has_value() && sz.value() == 20);

    lib7z::Byte buf[20];
    auto r = sub.read(buf, 20);
    CHECK(r.has_value() && r.value() == 20);
    for (int i = 0; i < 20; i++)
        CHECK(buf[i] == static_cast<lib7z::Byte>(10 + i));

    sub.seek(5, lib7z::io::SeekOrigin::Set);
    r = sub.read(buf, 3);
    CHECK(r.has_value() && r.value() == 3);
    CHECK(buf[0] == 15);

    std::printf("  test_sub_reader PASSED\n");
}

static void test_file_stream() {
    const char* testPath = "test_stream_smoke_tmp.bin";
    const lib7z::Byte testData[] = {'7', 'z', ' ', 'S', 't', 'r', 'e', 'a', 'm'};
    const lib7z::SizeT dataSize = sizeof(testData);

    {
        lib7z::io::FileOutStream writer;
        auto openResult = writer.createAlways(testPath);
        CHECK(openResult.has_value());
        auto wResult = writer.write(testData, dataSize);
        CHECK(wResult.has_value() && wResult.value() == dataSize);
    }

    {
        lib7z::io::FileInStream reader;
        auto openResult = reader.open(testPath);
        CHECK(openResult.has_value());

        auto sz = reader.size();
        CHECK(sz.has_value() && sz.value() == dataSize);

        lib7z::Byte buf[16] = {};
        auto rResult = reader.read(buf, dataSize);
        CHECK(rResult.has_value() && rResult.value() == dataSize);
        CHECK(std::memcmp(buf, testData, dataSize) == 0);

        auto seekResult = reader.seek(0, lib7z::io::SeekOrigin::Set);
        CHECK(seekResult.has_value());

        lib7z::Byte buf2[16] = {};
        auto r2 = reader.readExact(buf2, dataSize);
        CHECK(r2.has_value());
        CHECK(std::memcmp(buf2, testData, dataSize) == 0);
    }

    std::remove(testPath);
    std::printf("  test_file_stream PASSED\n");
}

static void test_property_value() {
    using namespace lib7z;

    PropertyValue pv = UInt32(42);
    CHECK(std::get<UInt32>(pv) == 42);

    PropertyValue strVal = std::string("test");
    CHECK(std::get<std::string>(strVal) == "test");

    FileTime ft{2024, 1, 15, 12, 30, 0, 0};
    PropertyValue timeVal = ft;
    auto& ft2 = std::get<FileTime>(timeVal);
    CHECK(ft2.year == 2024 && ft2.month == 1 && ft2.day == 15);

    std::printf("  test_property_value PASSED\n");
}

struct ConstructOnly {
    int value;
    explicit ConstructOnly(int v) : value(v) {}
    ConstructOnly(const ConstructOnly&) = default;
    ConstructOnly(ConstructOnly&&) noexcept = default;
    ConstructOnly& operator=(const ConstructOnly&) = delete;
    ConstructOnly& operator=(ConstructOnly&&) = delete;
};

static_assert(std::is_copy_constructible_v<lib7z::Result<std::string>>);
static_assert(std::is_copy_assignable_v<lib7z::Result<std::string>>);
static_assert(std::is_copy_constructible_v<lib7z::Result<ConstructOnly>>);
static_assert(!std::is_copy_assignable_v<lib7z::Result<ConstructOnly>>);
static_assert(std::is_move_assignable_v<lib7z::Result<ConstructOnly>>);
static_assert(!std::is_copy_constructible_v<lib7z::Result<std::unique_ptr<int>>>);
static_assert(!std::is_copy_assignable_v<lib7z::Result<std::unique_ptr<int>>>);
static_assert(std::is_move_constructible_v<lib7z::Result<std::unique_ptr<int>>>);
static_assert(std::is_move_assignable_v<lib7z::Result<std::unique_ptr<int>>>);
static_assert(std::is_copy_constructible_v<lib7z::VoidResult>);
static_assert(std::is_copy_assignable_v<lib7z::VoidResult>);

static void test_result_semantics() {
    using namespace lib7z;

    const Result<std::string> value = std::string("value");
    const Result<std::string> error = ErrorCode::DataError;
    auto copied = value;
    auto copiedError = error;
    CHECK(copied && *copied == "value");
    CHECK(!copiedError && copiedError.error() == ErrorCode::DataError);

    copied = Result<std::string>(std::string("other"));
    copied = value;
    CHECK(copied && *copied == "value");
    copied = error;
    CHECK(!copied && copied.error() == ErrorCode::DataError);
    copied = Result<std::string>(ErrorCode::UnexpectedEnd);
    copied = error;
    CHECK(!copied && copied.error() == ErrorCode::DataError);
    copied = value;
    CHECK(copied && *copied == "value");
    const auto& copiedAlias = copied;
    copied = copiedAlias;
    CHECK(copied && *copied == "value");
    const auto& errorAlias = copiedError;
    copiedError = errorAlias;
    CHECK(!copiedError && copiedError.error() == ErrorCode::DataError);

    Result<std::unique_ptr<int>> owned = std::make_unique<int>(7);
    auto moved = std::move(owned);
    CHECK(moved && **moved == 7);
    owned = std::move(moved);
    CHECK(owned && **owned == 7);
    Result<ConstructOnly> constructed = ConstructOnly(3);
    constructed = Result<ConstructOnly>(ConstructOnly(9));
    CHECK(constructed && constructed->value == 9);

    const VoidResult success;
    const VoidResult failure = ErrorCode::Unsupported;
    auto voidCopy = success;
    auto voidError = failure;
    CHECK(voidCopy);
    CHECK(!voidError && voidError.error() == ErrorCode::Unsupported);
    voidCopy = failure;
    CHECK(!voidCopy && voidCopy.error() == ErrorCode::Unsupported);
    voidError = success;
    CHECK(voidError);
    std::printf("  test_result_semantics PASSED\n");
}

int main() {
    std::printf("=== Phase 2 Stream Layer Smoke Tests ===\n\n");
    test_memory_stream();
    test_sub_reader();
    test_file_stream();
    test_property_value();
    test_result_semantics();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
