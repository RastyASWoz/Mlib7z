#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "Common.h"

#include <chrono>
#include <cstdio>

using namespace lib7z;

int cmdBench(const Options&) {
    std::printf("7-Zip 26.01 (lib7z) Benchmark\n\n");
    auto encoder = core::CodecRegistry::instance().createEncoder(0x30101);
    auto decoder = core::CodecRegistry::instance().createDecoder(0x30101);
    if (!encoder || !decoder) {
        std::fprintf(stderr, "ERROR: LZMA codec not available\n");
        return 1;
    }

    // Generate test data
    const SizeT kDataSize = 1 << 20; // 1 MB
    std::vector<Byte> data(kDataSize);
    for (SizeT i = 0; i < kDataSize; i++)
        data[i] = (Byte)(i * 7 + 13);

    // Compression benchmark
    auto t0 = std::chrono::high_resolution_clock::now();
    io::MemoryReader mr(data.data(), data.size());
    io::MemoryWriter mw;
    auto res = encoder->code(mr, mw, data.size(), {}, nullptr);
    auto t1 = std::chrono::high_resolution_clock::now();
    if (!res) {
        std::fprintf(stderr, "Compression failed\n");
        return 1;
    }

    double compTime = std::chrono::duration<double>(t1 - t0).count();
    auto& compData = mw.buffer();
    double compRatio = (double)compData.size() / kDataSize * 100;
    double compSpeed = kDataSize / compTime / 1048576.0;

    // Write LZMA properties for decoder
    io::MemoryWriter propWriter;
    auto propRes = encoder->writeCoderProperties(propWriter);
    if (!propRes) {
        std::fprintf(stderr, "writeCoderProperties failed\n");
        return 1;
    }
    auto& props = propWriter.buffer();

    // Set decoder properties
    decoder->setDecoderProperties(props.data(), props.size());

    // Decompression benchmark
    t0 = std::chrono::high_resolution_clock::now();
    io::MemoryReader mr2(compData.data(), compData.size());
    io::MemoryWriter mw2;
    res = decoder->code(mr2, mw2, compData.size(), {}, nullptr);
    t1 = std::chrono::high_resolution_clock::now();
    if (!res) {
        std::fprintf(stderr, "Decompression failed\n");
        return 1;
    }

    double decompTime = std::chrono::duration<double>(t1 - t0).count();
    double decompSpeed = kDataSize / decompTime / 1048576.0;

    std::printf("LZMA: %zu -> %zu bytes (%.1f%%)  Comp: %.1f MB/s  Decomp: %.1f MB/s\n", kDataSize, compData.size(),
                compRatio, compSpeed, decompSpeed);
    std::printf("Total rating: %.0f KB/s\n", (compSpeed + decompSpeed) * 512);
    return 0;
}
