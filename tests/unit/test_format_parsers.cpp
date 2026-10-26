// Split stream open / metadata / extraction test.
#include "lib7z/archive/Archive.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            g_failures++;                                                          \
        }                                                                          \
    } while (0)

#define CHECK_EQ(a, b)                                                                                                \
    do {                                                                                                              \
        if ((a) != (b)) {                                                                                             \
            std::fprintf(stderr, "FAIL: expected %lld, got %lld (%s:%d)\n", (long long)(b), (long long)(a), __FILE__, \
                         __LINE__);                                                                                   \
            g_failures++;                                                                                             \
        }                                                                                                             \
    } while (0)

#define CHECK_STREQ(a, b)                                                                                      \
    do {                                                                                                       \
        if (std::string(a) != std::string(b)) {                                                                \
            std::fprintf(stderr, "FAIL: expected \"%s\", got \"%s\" (%s:%d)\n", (b), (a), __FILE__, __LINE__); \
            g_failures++;                                                                                      \
        }                                                                                                      \
    } while (0)

using namespace lib7z;

static const Byte kTestData[] = "HelloFromFormatParserTest!";
static const size_t kTestDataLen = 26;

class TestExtractCallback : public archive::IArchiveExtractCallback {
  public:
    std::vector<std::vector<Byte>> results;
    io::MemoryWriter* cw = nullptr;

    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* out, Int32) -> VoidResult override {
        auto w = std::make_unique<io::MemoryWriter>();
        cw = w.get();
        *out = std::move(w);
        return {};
    }

    auto setOperationResult(Int32) -> VoidResult override {
        if (cw) {
            results.push_back(std::move(cw->buffer()));
            cw = nullptr;
        }
        return {};
    }
};

static void test_split() {
    std::printf("--- Split ---\n");

    // Split just passes through data — test open + extract
    std::vector<Byte> data(kTestData, kTestData + kTestDataLen);

    auto reader = core::ArchiveRegistry::instance().createReader("Split");
    CHECK(reader != nullptr);
    auto res = reader->open(std::make_unique<io::MemoryReader>(data));
    CHECK(res.has_value());
    CHECK_EQ(reader->numItems(), 1);

    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK_EQ(item0->size, kTestDataLen);

    UInt32 idx = 0;
    TestExtractCallback cb;
    CHECK(reader->extract(&idx, 1, 0, &cb).has_value());
    CHECK_EQ(cb.results.size(), 1);
    CHECK(std::memcmp(cb.results[0].data(), kTestData, kTestDataLen) == 0);

    std::printf("  test_split PASSED\n");
}

int main() {
    test_split();
    std::printf("Results: %d failures\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
