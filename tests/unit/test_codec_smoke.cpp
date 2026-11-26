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
extern void __deflate_decoder_anchor();
extern void __deflate_encoder_anchor();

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

static void test_deflate_long_codes() {
    // Independently checked with Python zlib.decompress(raw, -15). The literal,
    // length, end-of-block and distance codes reach 14/15 bits, exercising both
    // suffix trees and exact consumption at the end of input.
    const Byte packed[] = {
        0x0D, 0xEF, 0x81, 0xB4, 0x6D, 0xDB, 0xB6, 0x6D, 0xDB, 0xC6, 0x94, 0x4B, 0x6D, 0x7D,
        0xCC, 0xB5, 0xCF, 0x7D, 0xFE, 0xBA, 0xFF, 0xC7, 0x94, 0x4B, 0x6D, 0x7D, 0xCC, 0xB5,
        0xCF, 0x7D, 0xFF, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0xFF, 0xFE, 0xFF, 0xFF, 0x3F, 0xE0, 0xFF, 0x07,
    };
    std::vector<Byte> expected(133, 0);
    expected[129] = 13;
    auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
    CHECK(decoder != nullptr);
    if (!decoder)
        return;
    io::MemoryReader input(packed, sizeof(packed));
    io::MemoryWriter output;
    CHECK(decoder->code(input, output, sizeof(packed), expected.size(), nullptr));
    CHECK(output.buffer() == expected);
    CHECK(decoder->processedInputSize().value() == sizeof(packed));
    std::printf("  test_deflate_long_codes PASSED\n");
}

static void test_deflate_levels_and_window() {
    // Runs, overlapping periodic matches and longer references span several
    // 32 KiB window boundaries. The prefix also presents a lazy-match choice.
    const std::string prefix = "abcXbcdefghYabcdefgh|";
    std::vector<Byte> data(prefix.begin(), prefix.end());
    data.insert(data.end(), 70000, 'A');
    for (unsigned i = 0; i < 2000; ++i)
        data.insert(data.end(), prefix.begin(), prefix.end());
    for (unsigned i = 0; i < 32768; ++i)
        data.push_back(static_cast<Byte>(i * 17 + (i >> 8)));
    auto& registry = core::CodecRegistry::instance();
    auto encoder = registry.createEncoder(0x40108);
    auto decoder = registry.createDecoder(0x40108);
    CHECK(encoder && decoder);
    if (!encoder || !decoder)
        return;
    io::MemoryReader defaultInput(data);
    io::MemoryWriter defaultPacked;
    CHECK(encoder->code(defaultInput, defaultPacked, data.size(), {}, nullptr));
    std::vector<Byte> greedyPacked;
    for (UInt32 level : {0u, 1u, 3u, 5u, 7u, 9u}) {
        const codec::CoderProperty property{codec::CoderPropID::Level, level};
        CHECK(encoder->setProperties(&property, 1));
        io::MemoryReader input(data);
        io::MemoryWriter packed;
        CHECK(encoder->code(input, packed, data.size(), {}, nullptr));
        io::MemoryReader compressed(packed.buffer());
        io::MemoryWriter output;
        CHECK(decoder->code(compressed, output, packed.size(), data.size(), nullptr));
        CHECK(output.buffer() == data);
        if (level == 0) {
            CHECK(packed.size() > data.size());
            struct CancelOnOutput : codec::IProgress {
                auto onProgress(const UInt64*, const UInt64* out) -> bool override { return !out || !*out; }
            } cancel;
            io::MemoryReader cancellableInput(packed.buffer());
            io::MemoryWriter partial;
            auto result = decoder->code(cancellableInput, partial, packed.size(), data.size(), &cancel);
            CHECK(!result && result.error() == ErrorCode::ProgressAbort);
            CHECK(partial.size() > 0 && partial.size() < data.size());
            CHECK(cancellableInput.seek(0, io::SeekOrigin::Cur).value() < packed.size());
        }
        if (level == 1)
            greedyPacked = packed.buffer();
        if (level == 5) {
            CHECK(packed.buffer() == defaultPacked.buffer());
            CHECK(packed.buffer() != greedyPacked);
        }
    }
    const codec::CoderProperty invalidLevel{codec::CoderPropID::Level, UInt32{10}};
    const codec::CoderProperty invalidType{codec::CoderPropID::Level, true};
    CHECK(!encoder->setProperties(&invalidLevel, 1));
    CHECK(!encoder->setProperties(&invalidType, 1));
    std::printf("  test_deflate_levels_and_window PASSED\n");
}

static void test_deflate_block_selection() {
    auto& registry = core::CodecRegistry::instance();
    auto encoder = registry.createEncoder(0x40108);
    auto decoder = registry.createDecoder(0x40108);
    CHECK(encoder && decoder);
    if (!encoder || !decoder)
        return;
    auto encode = [&](const std::vector<Byte>& data, unsigned blockType) {
        io::MemoryReader input(data);
        io::MemoryWriter packed;
        CHECK(encoder->code(input, packed, data.size(), {}, nullptr));
        CHECK(!packed.buffer().empty());
        if (!packed.buffer().empty())
            CHECK(((packed.buffer()[0] >> 1) & 3u) == blockType);
        io::MemoryReader compressed(packed.buffer());
        io::MemoryWriter output;
        CHECK(decoder->code(compressed, output, packed.size(), data.size(), nullptr));
        CHECK(output.buffer() == data);
        return packed.takeBuffer();
    };
    // Fixed codes for "abc", independently decodable by zlib.
    const std::vector<Byte> fixed = {0x4B, 0x4C, 0x4A, 0x06, 0x00};
    CHECK(encode({'a', 'b', 'c'}, 1) == fixed);
    encode(std::vector<Byte>(70000, 'A'), 2);

    // These 25 distinct 9-bit literals tie the stored size after padding.
    // The existing tie rule selects stored, including its five-byte header.
    std::vector<Byte> tie(25);
    for (unsigned i = 0; i < tie.size(); ++i)
        tie[i] = static_cast<Byte>(144 + i);
    std::vector<Byte> stored = {1, 25, 0, 230, 255};
    stored.insert(stored.end(), tie.begin(), tie.end());
    CHECK(encode(tie, 0) == stored);

    // Stored output must split at 65535 bytes and mark only the last block.
    std::vector<Byte> randomData(70000);
    UInt32 seed = 1;
    for (auto& byte : randomData) {
        seed = seed * 1664525u + 1013904223u;
        byte = static_cast<Byte>(seed >> 24);
    }
    stored = {0, 255, 255, 0, 0};
    stored.insert(stored.end(), randomData.begin(), randomData.begin() + 65535);
    const Byte tailHeader[] = {1, 0x71, 0x11, 0x8E, 0xEE};
    stored.insert(stored.end(), tailHeader, tailHeader + sizeof(tailHeader));
    stored.insert(stored.end(), randomData.begin() + 65535, randomData.end());
    CHECK(encode(randomData, 0) == stored);
    std::printf("  test_deflate_block_selection PASSED\n");
}

int main() {
    std::printf("=== Phase 3 Codec Smoke Tests ===\n\n");

    // Force linker to pull in codec registration
    __lzma_decoder_reg_anchor();
    __lzma_encoder_reg_anchor();
    __deflate_decoder_anchor();
    __deflate_encoder_anchor();
    test_codec_registry();
    test_lzma_roundtrip();
    test_lzma_empty_input();
    test_deflate_long_codes();
    test_deflate_levels_and_window();
    test_deflate_block_selection();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
