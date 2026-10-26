#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace lib7z;

int main() {
    extern void __deflate_encoder_anchor();
    extern void __deflate_decoder_anchor();
    __deflate_encoder_anchor();
    __deflate_decoder_anchor();

    // Test 1: Unique data (no LZ77 matches)
    const char* input1 = "Hello Gzip Roundtrip! Testing via DeflateEncoder + GzHandler.";
    size_t len1 = std::strlen(input1);

    // Test 2: Repetitive data (triggers LZ77 matches)
    std::string pattern = "Compress me! This pattern repeats to make deflate worthwhile. ";
    std::string repStr;
    for (int i = 0; i < 10; i++)
        repStr += pattern;
    size_t len2 = repStr.size();

    for (int test = 1; test <= 2; test++) {
        const Byte* data;
        size_t len;
        if (test == 1) {
            data = (const Byte*)input1;
            len = len1;
            std::fprintf(stderr, "\n--- Test 1: Unique data (%zu bytes) ---\n", len);
        } else {
            data = (const Byte*)repStr.data();
            len = len2;
            std::fprintf(stderr, "\n--- Test 2: Repetitive data (%zu bytes) ---\n", len);
        }

        auto encoder = core::CodecRegistry::instance().createEncoder(0x40108);
        if (!encoder) {
            std::fprintf(stderr, "FAIL: no encoder\n");
            return 1;
        }

        io::MemoryReader mr(data, len);
        io::MemoryWriter mw;
        auto compRes = encoder->code(mr, mw, len, {}, nullptr);
        if (!compRes) {
            std::fprintf(stderr, "FAIL: encode error\n");
            return 1;
        }

        std::fprintf(stderr, "Encoded %zu bytes into %zu bytes\n", len, mw.size());

        auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
        if (!decoder) {
            std::fprintf(stderr, "FAIL: no decoder\n");
            return 1;
        }

        io::MemoryReader mr2(mw.data(), mw.size());
        io::MemoryWriter mw2;
        auto decRes = decoder->code(mr2, mw2, mw.size(), len, nullptr);
        if (!decRes) {
            std::fprintf(stderr, "FAIL: decode error\n");
            return 1;
        }

        std::fprintf(stderr, "Decoded %zu bytes (expected %zu)\n", mw2.size(), len);
        if (mw2.size() == len) {
            if (std::memcmp(mw2.data(), data, len) == 0) {
                std::fprintf(stderr, "PASS: data matches\n");
            } else {
                std::fprintf(stderr, "FAIL: data mismatch\n");
            }
        } else {
            std::fprintf(stderr, "FAIL: size mismatch\n");
        }
    }
    return 0;
}
