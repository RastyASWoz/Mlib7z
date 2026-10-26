// Smoke test for Phase 3 codec architecture
// LZMA round-trip: encode → decode → verify
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <cstring>
#include <vector>

// Force linker to pull in codec registration modules
extern void __lzma_decoder_reg_anchor();
extern void __lzma_encoder_reg_anchor();

static int g_failures = 0;
#define CHECK(expr)                                                                \
    do {                                                                           \
        if (!(expr)) {                                                             \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            g_failures++;                                                          \
        }                                                                          \
    } while (0)

using namespace lib7z;

static void test_codec_registry() {
    auto& reg = core::CodecRegistry::instance();
    auto* info = reg.findById(0x30101);
    CHECK(info != nullptr);
    CHECK(info->name == "LZMA");
    CHECK(info->decoderIsAssigned == true);
    CHECK(info->encoderIsAssigned == true);

    auto decoder = reg.createDecoder(0x30101);
    CHECK(decoder != nullptr);
    auto encoder = reg.createEncoder(0x30101);
    CHECK(encoder != nullptr);

    std::printf("  test_codec_registry PASSED\n");
}

static void test_lzma_roundtrip() {
    // Original test data
    const char* originalText = "Hello, 7z LZMA Codec! This is a test of the modern C++ wrapper "
                               "around the proven C LZMA algorithm. The quick brown fox jumps over the lazy dog. "
                               "Repeated text helps compression: 1234567890 ";
    std::string original;
    for (int i = 0; i < 400; i++)
        original += originalText;

    auto& reg = core::CodecRegistry::instance();

    // ---- Encode ----
    auto encoder = reg.createEncoder(0x30101);
    CHECK(encoder != nullptr);

    // Set properties: level 5, 1MB dictionary
    codec::CoderProperty props[] = {
        {codec::CoderPropID::Level, UInt32(5)},
        {codec::CoderPropID::DictionarySize, UInt32(1 << 20)},
        {codec::CoderPropID::NumFastBytes, UInt32(32)},
    };
    auto setupResult = encoder->setProperties(props, 3);
    CHECK(setupResult.has_value());

    // Write coder properties (needed by decoder)
    io::MemoryWriter propsWriter;
    auto propsOk = encoder->writeCoderProperties(propsWriter);
    CHECK(propsOk.has_value());
    CHECK(propsWriter.size() == 5); // LZMA_PROPS_SIZE

    // Compress
    io::MemoryReader inReader(reinterpret_cast<const Byte*>(original.data()), original.size());
    io::MemoryWriter compressedWriter;
    auto encodeResult = encoder->code(inReader, compressedWriter, original.size(), {}, nullptr);
    CHECK(encodeResult.has_value());
    CHECK(compressedWriter.size() > 0);

    // ---- Decode ----
    auto decoder = reg.createDecoder(0x30101);
    CHECK(decoder != nullptr);

    // Set decoder properties from the encoder's output
    auto setPropsResult = decoder->setDecoderProperties(propsWriter.data(), propsWriter.size());
    CHECK(setPropsResult.has_value());

    // Decompress
    io::MemoryReader compressedReader(compressedWriter.buffer());
    io::MemoryWriter decompressedWriter;
    auto decodeResult =
        decoder->code(compressedReader, decompressedWriter, compressedWriter.size(), original.size(), nullptr);
    CHECK(decodeResult.has_value());
    CHECK(decompressedWriter.size() == original.size());

    // Verify
    CHECK(std::memcmp(decompressedWriter.data(), original.data(), original.size()) == 0);

    std::printf("  test_lzma_roundtrip PASSED (in=%zu, compressed=%zu, out=%zu)\n", original.size(),
                compressedWriter.size(), decompressedWriter.size());
}

static void test_lzma_empty_input() {
    auto& reg = core::CodecRegistry::instance();
    auto encoder = reg.createEncoder(0x30101);
    CHECK(encoder != nullptr);

    // Encode empty data
    io::MemoryReader emptyInput(nullptr, 0);
    io::MemoryWriter compressed;
    auto encResult = encoder->code(emptyInput, compressed, 0, {}, nullptr);
    CHECK(encResult.has_value());

    auto decoder = reg.createDecoder(0x30101);
    CHECK(decoder != nullptr);

    // Write encoder properties
    io::MemoryWriter propsW;
    encoder->writeCoderProperties(propsW);
    decoder->setDecoderProperties(propsW.data(), propsW.size());

    // Decode
    io::MemoryReader compressedReader(compressed.buffer());
    io::MemoryWriter decompressed;
    auto decResult = decoder->code(compressedReader, decompressed, compressed.size(), 0, nullptr);
    CHECK(decResult.has_value());
    CHECK(decompressed.size() == 0);

    std::printf("  test_lzma_empty_input PASSED\n");
}

int main() {
    std::printf("=== Phase 3 Codec Smoke Tests ===\n\n");

    // Force linker to pull in codec registration
    __lzma_decoder_reg_anchor();
    __lzma_encoder_reg_anchor();
    test_codec_registry();
    test_lzma_roundtrip();
    test_lzma_empty_input();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
