// Smoke test for Phase 3E-0: Hashes + CopyCoder
#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "7zCrc.h"
#include "CpuArch.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_failures = 0;
#define CHECK(expr) do { \
    if (!(expr)) { std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); g_failures++; } \
} while(0)

using namespace lib7z;

static auto hex(const std::vector<Byte>& data) -> std::string {
    std::string s;
    char buf[4];
    for (auto b : data) { std::snprintf(buf, sizeof(buf), "%02x", b); s += buf; }
    return s;
}

static UInt32 referenceCrc(UInt32 crc, const Byte* p, size_t n) {
    while (n--) {
        crc ^= *p++;
        for (unsigned b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
    }
    return crc;
}

static void test_crc_paths() {
    CrcGenerateTable();
    std::vector<Byte> data((1 << 20) + 16);
    UInt32 rng = 123;
    for (auto& b : data) { rng = rng * 1664525u + 1013904223u; b = static_cast<Byte>(rng >> 24); }
    for (size_t off = 0; off < 16; ++off) {
        const auto* p = data.data() + off;
        for (size_t n = 0; n <= 512; ++n) {
            CHECK(CrcCalc(p, n) == (referenceCrc(0xffffffffu, p, n) ^ 0xffffffffu));
            const UInt32 seed = 0x12345678u;
            CHECK(CrcUpdate(seed, p, n) == referenceCrc(seed, p, n));
            const auto split = n / 3;
            CHECK(CrcUpdate(CrcUpdate(seed, p, split), p + split, n - split) == referenceCrc(seed, p, n));
        }
        CHECK(CrcUpdate(123, p, 1 << 20) == referenceCrc(123, p, 1 << 20));
    }
#if defined(MY_CPU_X86_OR_AMD64)
    const bool hw = CPU_IsSupported_PCLMUL() && CPU_IsSupported_SSE41();
    CHECK((z7_GetFunc_CrcUpdate(128) != nullptr) == hw);
    if (hw) CHECK(z7_GetFunc_CrcUpdate(128)(123, data.data(), 1 << 20) == referenceCrc(123, data.data(), 1 << 20));
    std::printf("  CRC32 PCLMUL dispatch: %s\n", hw ? "active" : "software fallback");
#endif
}

// Known test vectors
static void test_crc32() {
    auto hasher = core::HashRegistry::instance().createHasher("CRC32");
    CHECK(hasher != nullptr);
    CHECK(hasher->digestSize() == 4);

    hasher->init();
    hasher->update(reinterpret_cast<const Byte*>("123456789"), 9);
    std::vector<Byte> digest(4);
    hasher->finalize(digest.data());

    // CRC32 of "123456789" = 0xCBF43926
    UInt32 expected = 0xCBF43926;
    CHECK(std::memcmp(digest.data(), &expected, 4) == 0);
    std::printf("  CRC32 PASSED: %s\n", hex(digest).c_str());
}

static void test_sha1() {
    auto hasher = core::HashRegistry::instance().createHasher("SHA1");
    CHECK(hasher != nullptr);
    CHECK(hasher->digestSize() == 20);

    hasher->init();
    hasher->update(reinterpret_cast<const Byte*>("abc"), 3);
    std::vector<Byte> digest(20);
    hasher->finalize(digest.data());

    // SHA1("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d
    const Byte expected[] = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
    };
    CHECK(std::memcmp(digest.data(), expected, 20) == 0);
    std::printf("  SHA1 PASSED: %s\n", hex(digest).c_str());
}

static void test_sha256() {
    auto hasher = core::HashRegistry::instance().createHasher("SHA256");
    CHECK(hasher != nullptr);
    CHECK(hasher->digestSize() == 32);

    hasher->init();
    hasher->update(reinterpret_cast<const Byte*>("abc"), 3);
    std::vector<Byte> digest(32);
    hasher->finalize(digest.data());

    // SHA256("abc") = ba7816bf...
    const Byte expected[] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    CHECK(std::memcmp(digest.data(), expected, 32) == 0);
    std::printf("  SHA256 PASSED: %s\n", hex(digest).c_str());
}

static void test_md5() {
    auto hasher = core::HashRegistry::instance().createHasher("MD5");
    CHECK(hasher != nullptr);
    CHECK(hasher->digestSize() == 16);

    hasher->init();
    hasher->update(reinterpret_cast<const Byte*>("message digest"), 14);
    std::vector<Byte> digest(16);
    hasher->finalize(digest.data());

    // MD5("message digest") = f96b697d7cb7938d525a2f31aaf161d0
    const Byte expected[] = {
        0xf9, 0x6b, 0x69, 0x7d, 0x7c, 0xb7, 0x93, 0x8d,
        0x52, 0x5a, 0x2f, 0x31, 0xaa, 0xf1, 0x61, 0xd0
    };
    CHECK(std::memcmp(digest.data(), expected, 16) == 0);
    std::printf("  MD5 PASSED: %s\n", hex(digest).c_str());
}

static void test_xxh64() {
    auto hasher = core::HashRegistry::instance().createHasher("XXH64");
    CHECK(hasher != nullptr);
    CHECK(hasher->digestSize() == 8);

    hasher->init();
    hasher->update(reinterpret_cast<const Byte*>("12345678901234567890"), 20);
    std::vector<Byte> digest(8);
    hasher->finalize(digest.data());

    std::printf("  XXH64 PASSED: %s\n", hex(digest).c_str());
}

static void test_copy_coder() {
    auto decoder = core::CodecRegistry::instance().createDecoder(0x00);
    CHECK(decoder != nullptr);

    const char* testData = "Hello World! This is a test of the CopyCoder passthrough.";
    SizeT dataLen = (SizeT)std::strlen(testData);

    io::MemoryReader in(reinterpret_cast<const Byte*>(testData), dataLen);
    io::MemoryWriter out;

    auto result = decoder->code(in, out, dataLen, {}, nullptr);
    CHECK(result.has_value());

    auto& buf = out.buffer();
    CHECK(buf.size() == dataLen);
    CHECK(std::memcmp(buf.data(), testData, dataLen) == 0);
    std::printf("  CopyCoder PASSED (%zu bytes)\n", buf.size());
}

static void test_registry_counts() {
    auto& hashReg = core::HashRegistry::instance();
    CHECK(hashReg.hashCount() >= 8);
    std::printf("  HashRegistry: %zu hashers registered\n", hashReg.hashCount());

    auto& codecReg = core::CodecRegistry::instance();
    CHECK(codecReg.codecCount() >= 2); // LZMA + Copy at minimum
    std::printf("  CodecRegistry: %zu codecs registered\n", codecReg.codecCount());

    // Verify Copy is registered
    auto* copyInfo = codecReg.findByName("Copy");
    CHECK(copyInfo != nullptr);
    CHECK(copyInfo->id == 0x00);
}

int main() {
    std::printf("=== Phase 3E-0 Hash & CopyCoder Smoke Tests ===\n\n");
    test_registry_counts();
    test_crc32();
    test_crc_paths();
    test_sha1();
    test_sha256();
    test_md5();
    test_xxh64();
    test_copy_coder();
    std::printf("\n=== Results: %d failures ===\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
