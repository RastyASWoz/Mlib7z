// Smoke test for Phase 4 archive layer
#include "lib7z/archive/Archive.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/MemoryStream.h"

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

using namespace lib7z;
extern void __tar_handler_anchor();
extern void __z7z_handler_anchor();
extern void __z7z_writer_anchor();
extern void __zip_handler_anchor();
extern void __zip_writer_anchor();

class TestUpdateCallback : public archive::IArchiveUpdateCallback {
  public:
    std::vector<Byte> data;
    auto getUpdateItemInfo(UInt32, Int32* nd, Int32* np, UInt32* ia) -> VoidResult override {
        *nd = 1;
        *np = 1;
        *ia = (UInt32)(-1);
        return {};
    }
    auto getStream(UInt32, std::unique_ptr<io::SequentialReader>* in) -> VoidResult override {
        *in = std::make_unique<io::MemoryReader>(data.data(), data.size());
        return {};
    }
};

class ExternalBufferWriter : public io::SequentialWriter {
  public:
    explicit ExternalBufferWriter(std::vector<Byte>& out) : _out(out) {}
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        _out.insert(_out.end(), data, data + size);
        return size;
    }

  private:
    std::vector<Byte>& _out;
};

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

static std::vector<Byte> makeTar(const char* name, const char* data, size_t dataLen) {
    std::vector<Byte> tar;
    Byte header[512] = {};
    std::memcpy(header, name, std::strlen(name));
    std::memcpy(header + 100, "000644 ", 7);
    char sizeStr[13] = {};
    std::snprintf(sizeStr, sizeof(sizeStr), "%011llo ", (unsigned long long)dataLen);
    std::memcpy(header + 124, sizeStr, 12);
    std::memcpy(header + 136, "00000000000 ", 12);
    std::memset(header + 148, ' ', 8);
    header[156] = '0';
    UInt32 sum = 0;
    for (int i = 0; i < 512; i++)
        sum += header[i];
    char cs[9];
    std::snprintf(cs, sizeof(cs), "%07o", sum);
    std::memcpy(header + 148, cs, 7);
    tar.insert(tar.end(), header, header + 512);
    Byte dataBlock[512] = {};
    std::memcpy(dataBlock, data, dataLen);
    tar.insert(tar.end(), dataBlock, dataBlock + 512);
    Byte zero[512] = {};
    tar.insert(tar.end(), zero, zero + 512);
    tar.insert(tar.end(), zero, zero + 512);
    return tar;
}

static void test_tar_registry() {
    __tar_handler_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    auto* info = reg.findByName("Tar");
    CHECK(info != nullptr);
    CHECK(info->info.name == "Tar");
    CHECK(reg.createReader("Tar") != nullptr);
    std::fprintf(stderr, "  test_tar_registry PASSED\n");
}
static void test_tar_list() {
    auto tarData = makeTar("hello.txt", "Hello World!", 12);
    auto reader = core::ArchiveRegistry::instance().createReader("Tar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(tarData.data(), tarData.size())).has_value());
    CHECK(reader->numItems() == 1);
    auto item1 = reader->item(0);
    CHECK(item1.has_value());
    CHECK(item1.value().name == "hello.txt");
    CHECK(item1.value().size == 12);
    std::fprintf(stderr, "  test_tar_list PASSED\n");
}
static void test_tar_extract() {
    auto tarData = makeTar("test.txt", "TarExtractOK", 12);
    auto reader = core::ArchiveRegistry::instance().createReader("Tar");
    CHECK(reader->open(std::make_unique<io::MemoryReader>(tarData.data(), tarData.size())).has_value());
    UInt32 idx[] = {0};
    TestExtractCallback cb;
    CHECK(reader->extract(idx, 1, 0, &cb).has_value());
    CHECK(cb.results.size() == 1);
    CHECK(cb.results[0].size() == 12);
    CHECK(std::memcmp(cb.results[0].data(), "TarExtractOK", 12) == 0);
    std::fprintf(stderr, "  test_tar_extract PASSED\n");
}

static void test_7z_writer_registry_and_signature() {
    __z7z_handler_anchor();
    __z7z_writer_anchor();
    auto writer = core::ArchiveRegistry::instance().createWriter("7z");
    CHECK(writer != nullptr);
    TestUpdateCallback cb;
    const char* payload = "Hello7z";
    cb.data.assign(payload, payload + std::strlen(payload));
    std::vector<Byte> outBytes;
    auto out = std::make_unique<ExternalBufferWriter>(outBytes);
    CHECK(writer->updateItems(std::move(out), 1, &cb).has_value());
    CHECK(outBytes.size() >= 6);
    CHECK(outBytes[0] == '7');
    CHECK(outBytes[1] == 'z');
    CHECK(outBytes[2] == 0xBC);
    CHECK(outBytes[3] == 0xAF);
    CHECK(outBytes[4] == 0x27);
    CHECK(outBytes[5] == 0x1C);
    auto reader = core::ArchiveRegistry::instance().createReader("7z");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(outBytes.data(), outBytes.size())).has_value());
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0.value().size == 7);
    CHECK(item0.value().packedSize > 0);
    std::fprintf(stderr, "  test_7z_writer_registry_and_signature PASSED\n");
}

static void test_tar_checksum_validation() {
    auto badChecksum = makeTar("hello.txt", "Hello", 5);
    badChecksum[148] ^= 0x01;
    auto reader = core::ArchiveRegistry::instance().createReader("Tar");
    CHECK(reader != nullptr);
    auto res = reader->open(std::make_unique<io::MemoryReader>(badChecksum.data(), badChecksum.size()));
    CHECK(!res.has_value() && res.error() == ErrorCode::NoArchive);
    std::vector<Byte> shortBuf(200, 'A');
    auto res2 = reader->open(std::make_unique<io::MemoryReader>(shortBuf.data(), shortBuf.size()));
    CHECK(!res2.has_value() && res2.error() == ErrorCode::NoArchive);
    std::fprintf(stderr, "  test_tar_checksum_validation PASSED\n");
}

int main() {
    std::printf("=== Phase 4 Archive Smoke Tests ===\n\n");
    test_tar_registry();
    test_tar_list();
    test_tar_extract();
    test_7z_writer_registry_and_signature();
    test_tar_checksum_validation();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
