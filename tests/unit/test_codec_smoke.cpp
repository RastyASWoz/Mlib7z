// Smoke test for Phase 3 codec architecture
// LZMA round-trip: encode → decode → verify
#include <cstring>
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/FileStream.h"
#include <cstdio>
#include <vector>

// Force linker to pull in codec registration modules
extern void __lzma_decoder_reg_anchor();
extern void __lzma_encoder_reg_anchor();
extern void __deflate_decoder_anchor();
extern void __deflate_encoder_anchor();

static int g_failures = 0;
#define CHECK(expr) do { \
    if (!(expr)) { std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); g_failures++; } \
} while(0)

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
    for (int i = 0; i < 400; i++) original += originalText;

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
    auto decodeResult = decoder->code(compressedReader, decompressedWriter, compressedWriter.size(), original.size(), nullptr);
    CHECK(decodeResult.has_value());
    CHECK(decompressedWriter.size() == original.size());

    // Verify
    CHECK(std::memcmp(decompressedWriter.data(), original.data(), original.size()) == 0);

    std::printf("  test_lzma_roundtrip PASSED (in=%zu, compressed=%zu, out=%zu)\n",
                original.size(), compressedWriter.size(), decompressedWriter.size());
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
    // flat subtables and exact consumption at the end of input.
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
    if (!decoder) return;
    io::MemoryReader input(packed, sizeof(packed));
    io::MemoryWriter output;
    CHECK(decoder->code(input, output, sizeof(packed), expected.size(), nullptr));
    CHECK(output.buffer() == expected);
    CHECK(decoder->processedInputSize().value() == sizeof(packed));
    std::vector<Byte> withTrailer(packed, packed + sizeof(packed));
    withTrailer.insert(withTrailer.end(), 40, 0xA5);
    io::MemoryReader prefetched(withTrailer);
    io::MemoryWriter fastOutput;
    CHECK(decoder->code(prefetched, fastOutput, withTrailer.size(), {}, nullptr));
    CHECK(fastOutput.buffer() == expected);
    CHECK(decoder->processedInputSize().value() == sizeof(packed));
    std::printf("  test_deflate_long_codes PASSED\n");
}

// Independent fixed-code streams exercise overlap, input rewind, dictionaries,
// and Deflate64's extended length/distance without relying on our encoder.
static void test_deflate_fast_boundaries() {
    struct Bits {
        std::vector<Byte> bytes;
        unsigned bit = 0;
        void put(UInt32 value, unsigned count) {
            for (unsigned i = 0; i < count; ++i) {
                if (!bit) bytes.push_back(0);
                bytes.back() |= static_cast<Byte>(((value >> i) & 1) << bit);
                bit = (bit + 1) & 7;
            }
        }
        void huff(UInt32 code, unsigned count) {
            UInt32 rev = 0;
            for (unsigned i = 0; i < count; ++i) { rev = (rev << 1) | (code & 1); code >>= 1; }
            put(rev, count);
        }
        void fixed(unsigned sym) {
            if (sym < 144) huff(0x30 + sym, 8);
            else if (sym < 256) huff(0x190 + sym - 144, 9);
            else if (sym < 280) huff(sym - 256, 7);
            else huff(0xC0 + sym - 280, 8);
        }
    };
    struct ShortInput : io::MemoryReader {
        SizeT chunk;
        ShortInput(const std::vector<Byte>& data, SizeT size) : io::MemoryReader(data), chunk(size) {}
        auto read(Byte* data, SizeT size) -> Result<SizeT> override {
            return io::MemoryReader::read(data, std::min(size, chunk));
        }
    };
    const UInt32 starts[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
                            35,43,51,59,67,83,99,115,131,163,195,227,258};
    const unsigned extras[] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    auto& reg = core::CodecRegistry::instance();
    for (bool d64 : {false, true}) {
        auto decoder = reg.createDecoder(d64 ? 0x40109 : 0x40108);
        CHECK(decoder);
        if (!decoder) return;
        std::vector<Byte> preset(d64 ? 65536 : 32768);
        for (SizeT i = 0; i < preset.size(); ++i) preset[i] = static_cast<Byte>(i * 17 + i / 251);
        CHECK(decoder->setPresetDictionary(preset.data(), preset.size()));
        Bits stream; stream.put(3, 3); // final fixed block
        std::vector<Byte> history = preset;
        auto match = [&](unsigned sym, UInt32 extraValue, unsigned extraBits, UInt32 length, UInt32 distance) {
            stream.fixed(sym); stream.put(extraValue, extraBits);
            unsigned dsym = 0, dbits = 0;
            UInt32 base = 1;
            for (; dsym < 32; ++dsym) {
                dbits = dsym < 4 ? 0 : (dsym - 2) / 2;
                base = dsym < 4 ? dsym + 1 : ((2u | (dsym & 1)) << dbits) + 1;
                if (distance >= base && distance - base < (1u << dbits)) break;
            }
            stream.huff(dsym, 5); stream.put(distance - base, dbits);
            for (UInt32 i = 0; i < length; ++i) history.push_back(history[history.size() - distance]);
        };
        match(257, 0, 0, 3, static_cast<UInt32>(preset.size()));
        for (unsigned repeat = 0; repeat < 120; ++repeat) {
            for (UInt32 distance = 1; distance <= 9; ++distance) {
                for (UInt32 length : {3u, 7u, 8u, 9u, 16u, 258u}) {
                    unsigned index = 0;
                    while (index < (d64 ? 27u : 28u) && starts[index + 1] <= length) ++index;
                    match(257 + index, length - starts[index], extras[index], length, distance);
                }
            }
        }
        if (d64) match(285, 65535, 16, 65538, 65536);
        stream.fixed(256);
        const SizeT packedSize = stream.bytes.size();
        stream.bytes.insert(stream.bytes.end(), 40, 0xA5); // trailer/prefetch bytes
        const std::vector<Byte> expected(history.begin() + preset.size(), history.end());
        for (SizeT chunk : {SizeT{1}, SizeT{17}, SizeT{262144}}) {
            ShortInput input(stream.bytes, chunk);
            io::MemoryWriter output;
            CHECK(decoder->code(input, output, stream.bytes.size(), expected.size(), nullptr));
            CHECK(output.buffer() == expected);
            CHECK(decoder->processedInputSize().value() == packedSize);
        }
        ShortInput unknown(stream.bytes, 262144);
        io::MemoryWriter output;
        CHECK(decoder->code(unknown, output, {}, {}, nullptr));
        CHECK(output.buffer() == expected);
        CHECK(decoder->processedInputSize().value() == packedSize);
        ShortInput bounded(stream.bytes, 262144);
        io::MemoryWriter partial;
        auto result = decoder->code(bounded, partial, packedSize, expected.size() - 1, nullptr);
        CHECK(!result && result.error() == ErrorCode::DataError);
        CHECK(partial.size() <= expected.size() - 1);
        ShortInput truncated(stream.bytes, 17);
        io::MemoryWriter incomplete;
        CHECK(!decoder->code(truncated, incomplete, packedSize - 1, {}, nullptr));
        if (d64) {
            auto deflate32 = reg.createDecoder(0x40108);
            CHECK(deflate32->setPresetDictionary(preset.data(), preset.size()));
            ShortInput invalidDistance(stream.bytes, 262144);
            io::MemoryWriter invalid;
            CHECK(deflate32->code(invalidDistance, invalid, packedSize, {}, nullptr).error() == ErrorCode::DataError);
        }
    }
    // Code-length alphabet: 0 -> 0, 1 -> 10, 2 -> 11. Build dynamic trees
    // directly to distinguish valid singleton/empty alphabets from malformed ones.
    auto dynamic = [&](const std::vector<Byte>& lengths) {
        Bits b; b.put(5, 3); b.put(0, 5); b.put(0, 5); b.put(14, 4);
        const unsigned order[] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1};
        for (unsigned sym : order) b.put(sym == 0 ? 1 : sym == 1 || sym == 2 ? 2 : 0, 3);
        for (Byte len : lengths) { if (!len) b.huff(0, 1); else b.huff(len == 1 ? 2 : 3, 2); }
        b.put(0, 1); // singleton EOB
        return b.bytes;
    };
    std::vector<Byte> lengths(258, 0); lengths[256] = 1;
    auto decoder = reg.createDecoder(0x40108);
    auto verifyTree = [&](bool valid) {
        auto packed = dynamic(lengths);
        io::MemoryReader input(packed); io::MemoryWriter output;
        auto result = decoder->code(input, output, packed.size(), {}, nullptr);
        CHECK(valid ? bool(result) : !result && result.error() == ErrorCode::DataError);
    };
    verifyTree(true); // no distance codes, one EOB bit
    lengths[65] = 2; lengths[256] = 2; verifyTree(false); // incomplete literal tree
    lengths[65] = lengths[66] = lengths[256] = 1; verifyTree(false); // oversubscribed
    lengths.assign(258, 0); lengths[65] = 1; verifyTree(false); // absent EOB
    lengths[65] = 0; lengths[256] = 1; lengths[257] = 2; verifyTree(false); // incomplete distance tree
    std::printf("  test_deflate_fast_boundaries PASSED\n");
}

static void test_deflate_levels_and_window() {
    // Runs, overlapping periodic matches and longer references span several
    // 32 KiB window boundaries. The prefix also presents a lazy-match choice.
    const std::string prefix = "abcXbcdefghYabcdefgh|";
    std::vector<Byte> data(prefix.begin(), prefix.end());
    data.insert(data.end(), 70000, 'A');
    for (unsigned i = 0; i < 2000; ++i) data.insert(data.end(), prefix.begin(), prefix.end());
    for (unsigned i = 0; i < 32768; ++i) data.push_back(static_cast<Byte>(i * 17 + (i >> 8)));
    auto& registry = core::CodecRegistry::instance();
    auto encoder = registry.createEncoder(0x40108);
    auto decoder = registry.createDecoder(0x40108);
    CHECK(encoder && decoder);
    if (!encoder || !decoder) return;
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
        if (level == 1) greedyPacked = packed.buffer();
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
    if (!encoder || !decoder) return;
    auto encode = [&](const std::vector<Byte>& data, unsigned blockType) {
        io::MemoryReader input(data);
        io::MemoryWriter packed;
        CHECK(encoder->code(input, packed, data.size(), {}, nullptr));
        CHECK(!packed.buffer().empty());
        if (!packed.buffer().empty()) CHECK(((packed.buffer()[0] >> 1) & 3u) == blockType);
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
    for (unsigned i = 0; i < tie.size(); ++i) tie[i] = static_cast<Byte>(144 + i);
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

// Parallel chunks must form one stream, including history references, short
// reads, incompressible chunks, exact chunk multiples and serialized callbacks.
static void test_deflate_parallel() {
    std::vector<Byte> data(2 * 256 * 1024);
    UInt32 seed = 7;
    for (SizeT i = 0; i < data.size(); ++i) {
        seed = seed * 1664525u + 1013904223u;
        data[i] = i < 32768 || i >= 256 * 1024 ? Byte(seed >> 24) : data[i % 32768];
    }
    struct ShortInput : io::MemoryReader {
        using io::MemoryReader::MemoryReader;
        auto read(Byte* p, SizeT n) -> Result<SizeT> override { return io::MemoryReader::read(p, std::min(n, SizeT{997})); }
    };
    for (UInt32 level : {0u, 1u, 5u, 9u}) {
        std::vector<Byte> reference;
        for (UInt32 threads : {1u, 8u}) {
            auto encoder = core::CodecRegistry::instance().createEncoder(0x40108);
            codec::CoderProperty props[] = {{codec::CoderPropID::Level, level}, {codec::CoderPropID::NumThreads, threads}};
            CHECK(encoder->setProperties(props, 2));
            ShortInput input(data); io::MemoryWriter packed;
            CHECK(encoder->code(input, packed, {}, {}, nullptr));
            if (threads == 1) reference = packed.buffer();
            else CHECK(packed.buffer() == reference);
            auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
            io::MemoryReader compressed(packed.buffer()); io::MemoryWriter output;
            CHECK(decoder->code(compressed, output, {}, {}, nullptr));
            CHECK(output.buffer() == data);
            struct Cancel : codec::IProgress {
                unsigned calls = 0;
                bool onProgress(const UInt64*, const UInt64*) override { return ++calls < 3; }
            } cancel;
            ShortInput again(data); io::MemoryWriter partial;
            auto result = encoder->code(again, partial, {}, {}, &cancel);
            CHECK(!result && result.error() == ErrorCode::ProgressAbort);
        }
    }
}

static void test_lzma2_size_and_reuse() {
    auto& registry = core::CodecRegistry::instance();
    auto encoder = registry.createEncoder(0x21);
    CHECK(encoder);
    if (!encoder) return;
    const codec::CoderProperty props[] = {
        {codec::CoderPropID::DictionarySize, UInt32{1 << 20}},
        {codec::CoderPropID::Level, UInt32{1}},
    };
    CHECK(encoder->setNumThreads(4));
    CHECK(encoder->setProperties(props, 2));
    // Reuse after both smaller known inputs and unknown-size inputs. The 6 MiB
    // input spans multiple blocks with the requested 1 MiB dictionary.
    for (unsigned pass = 0; pass < 4; ++pass) {
        const SizeT size = pass == 0 ? SizeT{65536} : SizeT{6 << 20};
        std::vector<Byte> data(size);
        for (SizeT i = 0; i < size; ++i) data[i] = static_cast<Byte>(i * 17 + (i >> 8));
        io::MemoryWriter before;
        CHECK(encoder->writeCoderProperties(before));
        io::MemoryReader input(data);
        io::MemoryWriter packed;
        const std::optional<UInt64> inputSize = pass == 2 ? std::optional<UInt64>{} : size;
        CHECK(encoder->code(input, packed, inputSize, {}, nullptr));
        io::MemoryWriter after;
        CHECK(encoder->writeCoderProperties(after));
        for (const auto* properties : {&before, &after}) {
            auto decoder = registry.createDecoder(0x21);
            CHECK(decoder);
            if (!decoder) return;
            CHECK(decoder->setDecoderProperties(properties->data(), properties->size()));
            io::MemoryReader compressed(packed.buffer());
            io::MemoryWriter output;
            CHECK(decoder->code(compressed, output, packed.size(), size, nullptr));
            CHECK(output.buffer() == data);
        }
    }
    std::printf("  test_lzma2_size_and_reuse PASSED\n");
}

#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
static void test_zstd_streaming() {
    // Two raw blocks span multiple input buffers. No external encoder is needed.
    std::vector<Byte> expected(200000);
    for (SizeT i = 0; i < expected.size(); ++i) expected[i] = static_cast<Byte>(i * 17);
    std::vector<Byte> frame{0x28, 0xB5, 0x2F, 0xFD, 0xA0};
    for (unsigned shift = 0; shift < 32; shift += 8)
        frame.push_back(static_cast<Byte>(expected.size() >> shift));
    for (SizeT offset = 0; offset < expected.size(); offset += 100000) {
        const UInt32 header = (100000u << 3) | (offset ? 1u : 0u);
        for (unsigned shift = 0; shift < 24; shift += 8)
            frame.push_back(static_cast<Byte>(header >> shift));
        frame.insert(frame.end(), expected.begin() + offset, expected.begin() + offset + 100000);
    }
    class ShortInput : public io::MemoryReader {
    public:
        SizeT limit;
        ShortInput(const std::vector<Byte>& bytes, SizeT count) : io::MemoryReader(bytes), limit(count) {}
        auto read(Byte* data, SizeT size) -> Result<SizeT> override {
            return io::MemoryReader::read(data, std::min(size, limit));
        }
    };
    struct Progress : codec::IProgress {
        UInt64 consumed = 0, written = 0;
        bool cancel = false;
        auto onProgress(const UInt64* in, const UInt64* out) -> bool override {
            CHECK(in && out && *in >= consumed && *out >= written);
            consumed = *in; written = *out;
            return !cancel || !written;
        }
    };
    auto decoder = core::CodecRegistry::instance().createDecoder(0x4F71101);
    CHECK(decoder);
    if (!decoder) return;
    for (SizeT chunk : {SizeT{65536}, SizeT{97}}) {
        ShortInput input(frame, chunk);
        io::MemoryWriter output;
        Progress progress;
        CHECK(decoder->code(input, output, frame.size(), expected.size(), &progress));
        CHECK(output.buffer() == expected);
        CHECK(progress.consumed == frame.size() && progress.written == expected.size());
    }
    ShortInput cancellable(frame, 65536);
    io::MemoryWriter partial;
    Progress cancel; cancel.cancel = true;
    CHECK(decoder->code(cancellable, partial, frame.size(), {}, &cancel).error() == ErrorCode::ProgressAbort);
    CHECK(!partial.buffer().empty() && partial.size() < expected.size());
    CHECK(cancellable.seek(0, io::SeekOrigin::Cur).value() < frame.size());
    frame.pop_back();
    ShortInput truncated(frame, 97);
    io::MemoryWriter incomplete;
    CHECK(decoder->code(truncated, incomplete, frame.size(), {}, nullptr).error() == ErrorCode::UnexpectedEnd);
    std::printf("  test_zstd_streaming PASSED\n");
}

#endif

static void test_bzip2_mt_roundtrip() {
    auto& registry = core::CodecRegistry::instance();
    auto encoder = registry.createEncoder(0x40202);
    auto decoderMt = registry.createDecoder(0x40202);
    auto decoderSt = registry.createDecoder(0x40202);
    CHECK(encoder && decoderMt && decoderSt);
    if (!encoder || !decoderMt || !decoderSt) return;

    const SizeT size = SizeT{5} << 20;
    std::vector<Byte> data(size);
    UInt32 seed = 0x12345678u;
    for (SizeT i = 0; i < size; ++i) {
        seed = seed * 1664525u + 1013904223u;
        data[i] = i % (1u << 20) < (768u << 10) ? static_cast<Byte>(seed >> 24)
                                                            : static_cast<Byte>((seed >> 24) & 15);
    }
    // Runs cross both the 256 KiB reader boundary and multiple 259-byte RLE runs.
    std::memset(data.data() + (256u << 10) - 127, 'R', 40000);
    const codec::CoderProperty levelProp{codec::CoderPropID::Level, UInt32{9}};
    CHECK(encoder->setProperties(&levelProp, 1));
    CHECK(encoder->setNumThreads(4));

    io::MemoryReader in(data);
    io::MemoryWriter packed;
    CHECK(encoder->code(in, packed, data.size(), {}, nullptr));
    CHECK(packed.size() > 14);

    // Verify both multi-thread and single-thread BZip2 decoders reproduce exact bytes.
    CHECK(decoderMt->setNumThreads(4));
    io::MemoryReader packedMt(packed.buffer());
    io::MemoryWriter outMt;
    CHECK(decoderMt->code(packedMt, outMt, packed.size(), {}, nullptr));
    CHECK(outMt.buffer() == data);

    CHECK(decoderSt->setNumThreads(1));
    io::MemoryReader packedSt(packed.buffer());
    io::MemoryWriter outSt;
    CHECK(decoderSt->code(packedSt, outSt, packed.size(), {}, nullptr));
    CHECK(outSt.buffer() == data);
    // Persistent slots and worker scratch must also survive unknown-size input.
    class ShortInput : public io::MemoryReader {
    public:
        using io::MemoryReader::MemoryReader;
        auto read(Byte* dst, SizeT count) -> Result<SizeT> override {
            return io::MemoryReader::read(dst, std::min<SizeT>(count, 7919));
        }
    };
    ShortInput shortInput(data);
    io::MemoryWriter unknownPacked;
    CHECK(encoder->code(shortInput, unknownPacked, {}, {}, nullptr));
    CHECK(unknownPacked.buffer() == packed.buffer());
    CHECK(encoder->setNumThreads(1));
    io::MemoryReader singleInput(data);
    io::MemoryWriter singlePacked;
    CHECK(encoder->code(singleInput, singlePacked, data.size(), {}, nullptr));
    CHECK(singlePacked.buffer() == packed.buffer());
    CHECK(encoder->setNumThreads(4));
    struct CancelEncode : codec::IProgress {
        auto onProgress(const UInt64*, const UInt64* written) -> bool override { return *written <= 4; }
    } cancelEncode;
    io::MemoryReader cancelInput(data);
    io::MemoryWriter cancelPacked;
    CHECK(encoder->code(cancelInput, cancelPacked, data.size(), {}, &cancelEncode).error() == ErrorCode::ProgressAbort);

    std::vector<Byte> concatenated = packed.buffer();
    concatenated.insert(concatenated.end(), unknownPacked.buffer().begin(), unknownPacked.buffer().end());
    std::vector<Byte> doubled = data;
    doubled.insert(doubled.end(), data.begin(), data.end());
    for (auto* decoder : {decoderMt.get(), decoderSt.get()}) {
        ShortInput compressed(concatenated);
        io::MemoryWriter output;
        CHECK(decoder->code(compressed, output, {}, {}, nullptr));
        CHECK(output.buffer() == doubled);
        // The explicit input boundary excludes trailing unrelated bytes.
        std::vector<Byte> bounded = packed.buffer();
        bounded.insert(bounded.end(), 100, 0xFF);
        io::MemoryReader boundedInput(bounded);
        io::MemoryWriter boundedOutput;
        CHECK(decoder->code(boundedInput, boundedOutput, packed.size(), {}, nullptr));
        CHECK(boundedOutput.buffer() == data);
        CHECK(boundedInput.seek(0, io::SeekOrigin::Cur).value() == packed.size());
        std::vector<Byte> bad = packed.buffer();
        bad[10] ^= 1; // First block's stored CRC.
        io::MemoryReader badInput(bad);
        io::MemoryWriter badOutput;
        CHECK(decoder->code(badInput, badOutput, bad.size(), {}, nullptr).error() == ErrorCode::DataError);
        bad = packed.buffer(); bad.resize(bad.size() - 5);
        io::MemoryReader truncated(bad);
        io::MemoryWriter partial;
        const auto result = decoder->code(truncated, partial, bad.size(), {}, nullptr);
        CHECK(!result && (result.error() == ErrorCode::UnexpectedEnd || result.error() == ErrorCode::DataError));
        struct Cancel : codec::IProgress {
            UInt64 lastIn = 0, lastOut = 0;
            auto onProgress(const UInt64* consumed, const UInt64* written) -> bool override {
                CHECK(*consumed >= lastIn && *written >= lastOut);
                lastIn = *consumed; lastOut = *written;
                return !*written;
            }
        } cancel;
        io::MemoryReader cancellable(packed.buffer());
        io::MemoryWriter cancelled;
        CHECK(decoder->code(cancellable, cancelled, packed.size(), {}, &cancel).error() == ErrorCode::ProgressAbort);
        CHECK(cancelled.size() > 0 && cancelled.size() < data.size());
    }
    // A fully synthetic stream larger than the decoder window exercises compaction.
    std::vector<Byte> large;
    for (unsigned i = 0; i < 6; ++i) large.insert(large.end(), data.begin(), data.end());
    io::MemoryReader largeInput(large);
    io::MemoryWriter largePacked;
    CHECK(encoder->code(largeInput, largePacked, large.size(), {}, nullptr));
    CHECK(largePacked.size() > (24u << 20));
    io::MemoryReader largeCompressed(largePacked.buffer());
    io::MemoryWriter largeOutput;
    CHECK(decoderMt->code(largeCompressed, largeOutput, {}, {}, nullptr));
    CHECK(largeOutput.buffer() == large);

    // Build the NSIS variant from one ordinary block: no BZh header, no CRC,
    // one-byte block/end signatures and no randomisation flag.
    std::vector<Byte> small(data.begin(), data.begin() + 4096);
    io::MemoryReader smallInput(small);
    io::MemoryWriter smallPacked;
    CHECK(encoder->code(smallInput, smallPacked, small.size(), {}, nullptr));
    const auto& bytes = smallPacked.buffer();
    auto bit = [&](SizeT pos) { return (bytes[pos / 8] >> (7 - pos % 8)) & 1u; };
    SizeT end = 0;
    UInt64 sig = 0;
    for (SizeT i = 32; i < bytes.size() * 8; ++i) {
        sig = ((sig << 1) | bit(i)) & 0xFFFFFFFFFFFFull;
        if (sig == 0x177245385090ull) { end = i + 1 - 48; break; }
    }
    CHECK(end > 113);
    if (end > 113) {
        std::vector<Byte> nsis{0x31};
        SizeT dstBit = 8;
        auto append = [&](unsigned value) {
            if (dstBit % 8 == 0) nsis.push_back(0);
            nsis.back() |= static_cast<Byte>(value << (7 - dstBit % 8));
            ++dstBit;
        };
        for (SizeT i = 113; i < end; ++i) append(bit(i));
        for (unsigned i = 0; i < 8; ++i) append((0x17u >> (7 - i)) & 1);
        auto decoder = registry.createDecoder(0x40202);
        const codec::CoderProperty nsisProp{codec::CoderPropID::NsisMode, true};
        CHECK(decoder->setProperties(&nsisProp, 1));
        CHECK(decoder->setNumThreads(4));
        io::MemoryReader compressed(nsis);
        io::MemoryWriter output;
        CHECK(decoder->code(compressed, output, nsis.size(), {}, nullptr));
        CHECK(output.buffer() == small);
    }
    std::printf("  test_bzip2_mt_roundtrip PASSED\n");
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
    test_deflate_fast_boundaries();
    test_deflate_levels_and_window();
    test_deflate_block_selection();
    test_deflate_parallel();
    test_lzma2_size_and_reuse();
#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
    test_zstd_streaming();
#endif
    test_bzip2_mt_roundtrip();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
