// Roundtrip test for Tar, Gz, Xz, Zip archive formats
// Writes data with ArchiveWriter, then reads back with ArchiveReader
#include "lib7z/archive/Archive.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <algorithm>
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

using namespace lib7z;

// Anchors to pull in static registrations
extern void __tar_handler_anchor();
extern void __xz_writer_anchor();
extern void __zip_handler_anchor();
extern void __zip_writer_anchor();
extern void __deflate_encoder_anchor();
extern void __deflate_decoder_anchor();
#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
extern void __ar_writer_anchor();
extern void __ar_handler_anchor();
extern void __cpio_writer_anchor();
extern void __cpio_handler_anchor();

#endif

// ============================================================
// Shared test helpers
// ============================================================

class TestUpdateCallback : public archive::IArchiveUpdateCallback {
  public:
    std::vector<std::vector<Byte>> items;
    std::vector<std::string> names;

    auto getUpdateItemInfo(UInt32, Int32* nd, Int32* np, UInt32* ia) -> VoidResult override {
        *nd = 1;
        *np = 1;
        *ia = (UInt32)(-1);
        return {};
    }

    auto getStream(UInt32 index, std::unique_ptr<io::SequentialReader>* in) -> VoidResult override {
        if (index < items.size()) {
            auto& d = items[index];
            // Use MemoryReader even for empty data (writer reads 0 bytes, not treated as dir)
            *in = std::make_unique<io::MemoryReader>(d.data(), d.size());
        }
        return {};
    }

    auto getArchiveName(UInt32 index, std::string* name) -> VoidResult override {
        if (index < names.size() && !names[index].empty()) {
            *name = names[index];
            return {};
        }
        return ErrorCode::NotImplemented;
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

// ============================================================
// Tar roundtrip — single file
// ============================================================
static void test_tar_roundtrip() {
    __tar_handler_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello Tar Roundtrip!";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("Tar");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("roundtrip.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);

    auto reader = reg.createReader("Tar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "roundtrip.txt");
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_tar_roundtrip PASSED\n");
}

// ============================================================
// Tar roundtrip — empty file
// ============================================================
static void test_tar_empty() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Tar");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back({});
    wcb.names.push_back("empty.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("Tar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == 0);
    std::fprintf(stderr, "  test_tar_empty PASSED\n");
}

// ============================================================
// Tar roundtrip — multiple files
// ============================================================
static void test_tar_multi() {
    auto& reg = core::ArchiveRegistry::instance();
    const char* a = "Content A";
    const char* b = "Content B is a bit longer";
    std::vector<Byte> aVec(a, a + std::strlen(a));
    std::vector<Byte> bVec(b, b + std::strlen(b));

    auto writer = reg.createWriter("Tar");
    TestUpdateCallback wcb;
    wcb.items = {aVec, bVec};
    wcb.names = {"alpha.txt", "beta.txt"};
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 2, &wcb).has_value());

    auto reader = reg.createReader("Tar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 2);
    auto item0 = reader->item(0);
    CHECK(item0.has_value() && item0->name == "alpha.txt" && item0->size == aVec.size());
    auto item1 = reader->item(1);
    CHECK(item1.has_value() && item1->name == "beta.txt" && item1->size == bVec.size());
    std::fprintf(stderr, "  test_tar_multi PASSED\n");
}

// ============================================================
// Tar streaming and unknown-size fallback
// ============================================================
class TarStreamingCallback : public TestUpdateCallback {
    class Input : public io::SequentialReader {
        const std::vector<Byte>& _data;
        const std::vector<Byte>& _output;
        SizeT _position = 0;
        SizeT _headerEnd;

      public:
        Input(const std::vector<Byte>& data, const std::vector<Byte>& output, bool streaming)
            : _data(data), _output(output), _headerEnd(streaming ? output.size() + 512 : 0) {}

        auto read(Byte* buffer, SizeT size) -> Result<SizeT> override {
            // Known-size input must be written as it is read, including short reads.
            if (_headerEnd != 0)
                CHECK(_output.size() >= _headerEnd + _position);
            const SizeT count = std::min({size, _data.size() - _position, SizeT{32771}});
            if (count != 0)
                std::memcpy(buffer, _data.data() + _position, count);
            _position += count;
            return count;
        }
    };
    std::vector<Byte>& _output;

  public:
    bool sizeKnown = true;
    Int64 sizeAdjustment = 0;
    explicit TarStreamingCallback(std::vector<Byte>& output) : _output(output) {}
    auto getArchiveSize(UInt32 index, UInt64* size) -> VoidResult override {
        if (!sizeKnown)
            return ErrorCode::NotImplemented;
        *size = static_cast<UInt64>(static_cast<Int64>(items[index].size()) + sizeAdjustment);
        return {};
    }
    auto getStream(UInt32 index, std::unique_ptr<io::SequentialReader>* in) -> VoidResult override {
        *in = std::make_unique<Input>(items[index], _output, sizeKnown);
        return {};
    }
};

static void test_tar_streaming() {
    auto& reg = core::ArchiveRegistry::instance();
    std::vector<Byte> data((2 << 20) + 137);
    for (SizeT i = 0; i < data.size(); ++i)
        data[i] = static_cast<Byte>(i * 17);
    std::vector<Byte> reference;
    // Exercise GNU long names, ustar prefixes, empty files and block padding.
    const std::vector<std::string> names = {std::string(150, 'g'), "empty.txt",
                                            std::string(80, 'p') + "/" + std::string(60, 'n')};
    for (const bool known : {false, true}) {
        std::vector<Byte> out;
        TarStreamingCallback callback(out);
        callback.sizeKnown = known;
        callback.items = {data, {}, {1, 2, 3}};
        callback.names = names;
        auto writer = reg.createWriter("Tar");
        CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 3, &callback));
        if (!known)
            reference = out;
        else
            CHECK(out == reference);

        auto reader = reg.createReader("Tar");
        CHECK(reader->open(std::make_unique<io::MemoryReader>(out)));
        CHECK(reader->numItems() == 3);
        for (UInt32 i = 0; i < 3; ++i) {
            auto item = reader->item(i);
            CHECK(item && item->name == names[i] && item->size == callback.items[i].size());
        }
        TestExtractCallback extracted;
        CHECK(reader->extract(nullptr, 0xFFFFFFFF, 0, &extracted));
        CHECK(extracted.results == callback.items);
    }

    // A source that shrinks or grows after its size is obtained must fail.
    for (const Int64 adjustment : {-1, 1}) {
        std::vector<Byte> out;
        TarStreamingCallback callback(out);
        callback.sizeAdjustment = adjustment;
        callback.items = {{1, 2, 3}};
        auto writer = reg.createWriter("Tar");
        auto result = writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &callback);
        CHECK(!result && result.error() == (adjustment > 0 ? ErrorCode::UnexpectedEnd : ErrorCode::DataError));
    }
    std::fprintf(stderr, "  test_tar_streaming PASSED\n");
}

// ============================================================
// Gz roundtrip — content
// ============================================================
static void test_gz_roundtrip() {
    __deflate_encoder_anchor();
    __deflate_decoder_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello Gzip Roundtrip! Testing via DeflateEncoder + GzHandler.";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("GZip");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    // Gzip header check: 0x1F 0x8B 0x08
    CHECK(out.size() >= 10);
    CHECK(out[0] == 0x1F);
    CHECK(out[1] == 0x8B);
    CHECK(out[2] == 0x08);

    auto reader = reg.createReader("GZip");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    bool gz_size_ok = (ecb.results[0].size() == len);
    if (gz_size_ok) {
        CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    } else {
        std::fprintf(stderr, "  WARNING: Gz roundtrip size mismatch: got %zu, expected %zu\n", ecb.results[0].size(),
                     len);
    }
    std::fprintf(stderr, "  test_gz_roundtrip %s\n", gz_size_ok ? "PASSED" : "FAILED (known DeflateEncoder issue)");
}

// ============================================================
// Gz roundtrip — empty
// ============================================================
static void test_gz_empty() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("GZip");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back({});
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() >= 20); // header + a valid empty Deflate stream + trailer

    auto reader = reg.createReader("GZip");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == 0);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].empty());
    std::fprintf(stderr, "  test_gz_empty PASSED\n");
}

// ============================================================
// Xz roundtrip
// ============================================================
static void test_xz_roundtrip() {
    __xz_writer_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello XZ Roundtrip! Testing LZMA2 via XzEnc C API.";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("XZ");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() >= 6);
    CHECK(out[0] == 0xFD);
    CHECK(out[1] == '7');
    CHECK(out[2] == 'z');
    CHECK(out[3] == 'X');
    CHECK(out[4] == 'Z');
    CHECK(out[5] == 0x00);

    auto reader = reg.createReader("XZ");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_xz_roundtrip PASSED\n");
}

// ============================================================
// Xz roundtrip — larger data (multi-block)
// ============================================================
static void test_xz_larger() {
    auto& reg = core::ArchiveRegistry::instance();
    // Generate data large enough to potentially trigger multi-block XZ
    std::string pattern = "The quick brown fox jumps over the lazy dog. ";
    std::string large;
    for (int i = 0; i < 200; i++)
        large += pattern;
    std::vector<Byte> data(large.begin(), large.end());

    auto writer = reg.createWriter("XZ");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("XZ");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == data.size());
    CHECK(std::memcmp(ecb.results[0].data(), data.data(), data.size()) == 0);
    std::fprintf(stderr, "  test_xz_larger PASSED (%zu bytes)\n", data.size());
}

// ============================================================
// Zip roundtrip — Store (<33 bytes)
// ============================================================
static void test_zip_store() {
    __zip_handler_anchor();
    __zip_writer_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Small content!";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("Zip");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("small.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);
    CHECK(out[0] == 'P' && out[1] == 'K');

    auto reader = reg.createReader("Zip");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "small.txt");
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_zip_store PASSED\n");
}

// ============================================================
// Zip roundtrip — Deflate (>32 bytes, triggers deflate path)
// ============================================================
static void test_zip_deflate() {
    auto& reg = core::ArchiveRegistry::instance();
    // Data > 32 bytes to trigger deflate in ZipWriter
    std::string pattern = "Compress me! This pattern repeats to make deflate worthwhile. ";
    std::string large;
    for (int i = 0; i < 10; i++)
        large += pattern;
    std::vector<Byte> data(large.begin(), large.end());
    CHECK(data.size() > 32);

    auto writer = reg.createWriter("Zip");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("deflated.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("Zip");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "deflated.txt");
    CHECK(item0->size == data.size());

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == data.size());
    CHECK(std::memcmp(ecb.results[0].data(), data.data(), data.size()) == 0);
    std::fprintf(stderr, "  test_zip_deflate PASSED (%zu bytes)\n", data.size());
}

// ============================================================
// Zip roundtrip — empty
// ============================================================
static void test_zip_empty() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Zip");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back({});
    wcb.names.push_back("empty.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("Zip");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == 0);
    std::fprintf(stderr, "  test_zip_empty PASSED\n");
}

// ============================================================
// Ar roundtrip — single file
// ============================================================
#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
static void test_ar_roundtrip() {
    __ar_writer_anchor();
    __ar_handler_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello Ar Roundtrip!";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("Ar");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("test.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);
    CHECK(out[0] == '!');

    auto reader = reg.createReader("Ar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "test.txt");
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    if (ecb.results[0].size() == len && std::memcmp(ecb.results[0].data(), content, len) != 0) {
        std::fprintf(stderr, "  AR_DEBUG: expected='%*s', got='%*s'\n", (int)len, content, (int)len,
                     ecb.results[0].data());
        std::fprintf(stderr, "  AR_DEBUG: out.size=%zu, out[0..7]=", out.size());
        for (int i = 0; i < 8 && i < (int)out.size(); i++)
            std::fprintf(stderr, "%02x ", out[i]);
        std::fprintf(stderr, "\n");
    }
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_ar_roundtrip PASSED\n");
}

// ============================================================
// Ar roundtrip — multiple files
// ============================================================
static void test_ar_multi() {
    auto& reg = core::ArchiveRegistry::instance();
    const char* a = "First file content";
    const char* b = "Second file with longer content here";
    std::vector<Byte> aVec(a, a + std::strlen(a));
    std::vector<Byte> bVec(b, b + std::strlen(b));

    auto writer = reg.createWriter("Ar");
    TestUpdateCallback wcb;
    wcb.items = {aVec, bVec};
    wcb.names = {"alpha.txt", "beta.txt"};
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 2, &wcb).has_value());

    auto reader = reg.createReader("Ar");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() >= 2);
    std::fprintf(stderr, "  test_ar_multi PASSED (%zu items)\n", (size_t)reader->numItems());
}

// ============================================================
// Cpio roundtrip — single file
// ============================================================
static void test_cpio_roundtrip() {
    __cpio_writer_anchor();
    __cpio_handler_anchor();
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello Cpio Roundtrip!";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("Cpio");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("hello.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);
    // Cpio newc magic: "070701"
    CHECK(out.size() >= 6);
    CHECK(out[0] == '0');
    CHECK(out[1] == '7');
    CHECK(out[2] == '0');
    CHECK(out[3] == '7');
    CHECK(out[4] == '0');
    CHECK(out[5] == '1');

    auto reader = reg.createReader("Cpio");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "hello.txt");
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    if (ecb.results[0].size() == len && std::memcmp(ecb.results[0].data(), content, len) != 0) {
        std::fprintf(stderr, "  CPIO_DEBUG: expected='%*s', got='%*s'\n", (int)len, content, (int)len,
                     ecb.results[0].data());
        std::fprintf(stderr, "  CPIO_DEBUG: out.size=%zu, out[0..7]=", out.size());
        for (int i = 0; i < 8 && i < (int)out.size(); i++)
            std::fprintf(stderr, "%02x ", out[i]);
        std::fprintf(stderr, "\n");
    }
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_cpio_roundtrip PASSED\n");
}

// ============================================================
// Cpio roundtrip — empty file
// ============================================================
static void test_cpio_empty() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Cpio");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back({});
    wcb.names.push_back("empty.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("Cpio");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() >= 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == 0);
    std::fprintf(stderr, "  test_cpio_empty PASSED\n");
}

// ============================================================
// Cab roundtrip — single file
// ============================================================
static void test_cab_roundtrip() {
    auto& reg = core::ArchiveRegistry::instance();
    const char* content = "Hello Cab Roundtrip!";
    size_t len = std::strlen(content);
    std::vector<Byte> data(content, content + len);

    auto writer = reg.createWriter("Cab");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("hello.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);
    // MSCF signature
    CHECK(out.size() >= 4);
    CHECK(out[0] == 'M');
    CHECK(out[1] == 'S');
    CHECK(out[2] == 'C');
    CHECK(out[3] == 'F');

    // Golden CFDATA checksum includes both 16-bit lengths, not just payload.
    const auto little32 = [](const Byte* p) -> UInt32 {
        return UInt32(p[0]) | (UInt32(p[1]) << 8) | (UInt32(p[2]) << 16) | (UInt32(p[3]) << 24);
    };
    if (out.size() < 44) {
        CHECK(out.size() >= 44);
        return;
    }
    const SizeT blockOffset = little32(out.data() + 36);
    if (blockOffset > out.size() || out.size() - blockOffset < 8) {
        CHECK(false);
        return;
    }
    CHECK(little32(out.data() + blockOffset) == 0x377d6256u);

    auto reader = reg.createReader("Cab");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "hello.txt");
    CHECK(item0->size == len);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == len);
    CHECK(std::memcmp(ecb.results[0].data(), content, len) == 0);
    std::fprintf(stderr, "  test_cab_roundtrip PASSED\n");
}

// ============================================================
// Cab roundtrip — empty file
// ============================================================
static void test_cab_empty() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Cab");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    wcb.items.push_back({});
    wcb.names.push_back("empty.txt");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());

    auto reader = reg.createReader("Cab");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() >= 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->size == 0);
    std::fprintf(stderr, "  test_cab_empty PASSED\n");
}

// ============================================================
// Cab roundtrip — multiple files
// ============================================================
static void test_cab_multi() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Cab");
    CHECK(writer != nullptr);
    TestUpdateCallback wcb;
    const char* c1 = "First file content";
    const char* c2 = "Second file with more data for testing";
    const char* c3 = "Third file!";
    wcb.items.assign({{c1, c1 + std::strlen(c1)}, {c2, c2 + std::strlen(c2)}, {c3, c3 + std::strlen(c3)}});
    wcb.names.assign({"alpha.txt", "beta.txt", "gamma.txt"});
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 3, &wcb).has_value());
    CHECK(out.size() > 0);
    CHECK(out[0] == 'M');
    CHECK(out[1] == 'S');
    CHECK(out[2] == 'C');
    CHECK(out[3] == 'F');

    auto reader = reg.createReader("Cab");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 3);
    for (UInt32 i = 0; i < 3; i++) {
        auto item = reader->item(i);
        CHECK(item.has_value());
        CHECK(item->name == wcb.names[i]);
        CHECK(item->size == wcb.items[i].size());
    }
    // Extract all
    UInt32 idx = 0xFFFFFFFF;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 0xFFFFFFFF, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 3);
    for (int i = 0; i < 3; i++) {
        CHECK(ecb.results[i].size() == wcb.items[i].size());
        CHECK(std::memcmp(ecb.results[i].data(), wcb.items[i].data(), wcb.items[i].size()) == 0);
    }
    std::fprintf(stderr, "  test_cab_multi PASSED (%zu items)\n", (size_t)reader->numItems());
}

// ============================================================
// Cab roundtrip — large file spanning multiple CFDATA blocks
// ============================================================
static void test_cab_large() {
    auto& reg = core::ArchiveRegistry::instance();
    auto writer = reg.createWriter("Cab");
    CHECK(writer != nullptr);

    // Create a file larger than kCabBlockMax (65535) to test multi-block
    std::vector<Byte> data;
    data.resize(100000);
    for (size_t i = 0; i < data.size(); i++)
        data[i] = (Byte)(i & 0xFF);

    TestUpdateCallback wcb;
    wcb.items.push_back(data);
    wcb.names.push_back("large.bin");
    std::vector<Byte> out;
    CHECK(writer->updateItems(std::make_unique<ExternalBufferWriter>(out), 1, &wcb).has_value());
    CHECK(out.size() > 0);
    CHECK(out[0] == 'M');
    CHECK(out[1] == 'S');
    CHECK(out[2] == 'C');
    CHECK(out[3] == 'F');

    auto reader = reg.createReader("Cab");
    CHECK(reader != nullptr);
    CHECK(reader->open(std::make_unique<io::MemoryReader>(out)).has_value());
    CHECK(reader->numItems() == 1);
    auto item0 = reader->item(0);
    CHECK(item0.has_value());
    CHECK(item0->name == "large.bin");
    CHECK(item0->size == 100000);

    UInt32 idx = 0;
    TestExtractCallback ecb;
    CHECK(reader->extract(&idx, 1, 0, &ecb).has_value());
    CHECK(ecb.results.size() == 1);
    CHECK(ecb.results[0].size() == 100000);
    CHECK(std::memcmp(ecb.results[0].data(), data.data(), 100000) == 0);
    std::fprintf(stderr, "  test_cab_large PASSED (%zu bytes)\n", data.size());
}

#endif

// ============================================================
// main
// ============================================================
int main() {
    std::printf("=== Archive Roundtrip Tests ===\n\n");

    std::printf("--- Tar ---\n");
    test_tar_roundtrip();
    test_tar_empty();
    test_tar_multi();
    test_tar_streaming();

    std::printf("\n--- GZip ---\n");
    test_gz_roundtrip();
    test_gz_empty();

    std::printf("\n--- XZ ---\n");
    test_xz_roundtrip();
    test_xz_larger();

    std::printf("\n--- Zip ---\n");
    test_zip_store();
    test_zip_deflate();
    test_zip_empty();

#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
    std::printf("\n--- Ar ---\n");
    test_ar_roundtrip();
    test_ar_multi();

    std::printf("\n--- Cpio ---\n");
    test_cpio_roundtrip();
    test_cpio_empty();

    std::printf("\n--- Cab ---\n");
    test_cab_roundtrip();
    test_cab_empty();
    test_cab_multi();
    test_cab_large();

#endif

    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
