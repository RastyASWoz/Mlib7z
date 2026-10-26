/* test_varint.c -- test writeVarInt <-> ReadNumber round-trip */

#include "7z.h"
#include "7zCrc.h"
#include <stdio.h>
#include <string.h>

/* Copy of the reference 7z varint encoder (matches C/7zArcIn.c ReadNumber) */
static unsigned encodeZ7Varint(Byte *buf, UInt64 v) {
    if (v < 0x80) {
        buf[0] = (Byte)v;
        return 1;
    }
    if (v < 0x4000) {
        /* 2 bytes: 6+8 = 14 bits */
        buf[0] = (Byte)(0x80 | ((v >> 8) & 0x3F));
        buf[1] = (Byte)(v & 0xFF);
        return 2;
    }
    /* Find byte count using the C parser's encoding scheme */
    unsigned numBytes = 3;
    for (;;) {
        /* For N bytes total: flag bits = N-1 (bits 7 down to 7-(N-2)), stop bit at 8-N, data in bits (7-N) down to 0 */
        unsigned firstDataBits = (numBytes < 9) ? (8 - numBytes) : 0;
        UInt64 maxVal;
        if (firstDataBits == 0) {
            maxVal = (numBytes == 9) ? ~0ULL : ((1ULL << (8 * (numBytes - 1))) - 1);
        } else {
            maxVal = ((1ULL << firstDataBits) << (8 * (numBytes - 1))) - 1;
        }
        if (v <= maxVal)
            break;
        if (numBytes >= 9)
            break;
        numBytes++;
    }

    unsigned followBytes = numBytes - 1;
    unsigned firstDataBits = (numBytes < 9) ? (8 - numBytes) : 0;
    unsigned stopBit = (numBytes < 9) ? (8 - numBytes) : 0;

    Byte firstByte = 0;
    /* Set flag bits: bits 7 down to stopBit+1 = 1 */
    for (int bit = 7; bit >= (int)(stopBit + 1); bit--)
        firstByte |= (1 << bit);

    /* Set data bits in positions stopBit-1 down to 0 */
    if (stopBit > 0) {
        Byte dataMask = (Byte)((1 << stopBit) - 1);
        Byte highBits = (Byte)((v >> (followBytes * 8)) & dataMask);
        firstByte |= highBits;
    }

    buf[0] = firstByte;
    for (unsigned i = 0; i < followBytes; i++)
        buf[i + 1] = (Byte)(v >> (i * 8));

    return numBytes;
}

/* Reimplement the original writer's writeVarInt for comparison */
static unsigned encodeWriterVarint(Byte *buf, UInt64 v) {
    if (v < 0x80) {
        buf[0] = (Byte)v;
        return 1;
    }

    struct Spec { Byte base; int dataBits; };
    static const Spec specs[] = {
        {0x80, 6}, {0xC0, 5}, {0xE0, 4}, {0xF0, 3},
        {0xF8, 2}, {0xFC, 1}, {0xFE, 0}, {0xFF, 0}
    };

    int N = -1;
    for (int n = 0; n < 8; n++) {
        int numDataBytes = n + 1;
        UInt64 maxVal = (((UInt64)1 << specs[n].dataBits) << (numDataBytes * 8)) - 1;
        if (v <= maxVal) { N = numDataBytes; break; }
    }
    if (N < 0) N = 8;

    int idx = N - 1;
    Byte firstByte = specs[idx].base;
    int dataBits = specs[idx].dataBits;

    if (dataBits > 0) {
        UInt64 highMask = ((UInt64)1 << dataBits) - 1;
        Byte highPart = (Byte)((v >> (N * 8)) & highMask);
        firstByte |= highPart;
    }

    buf[0] = firstByte;
    for (int i = 0; i < N; i++)
        buf[i + 1] = (Byte)(v >> (i * 8));

    return N + 1;
}

/* Copy of the C parser's ReadNumber */
typedef struct {
    const Byte *Data;
    size_t Size;
} CSzDataTest;

#define SZ_READ_BYTE_TEST(p) \
    if (sd->Size == 0) return SZ_ERROR_ARCHIVE; \
    p = *sd->Data; \
    sd->Data++; \
    sd->Size--;

static int ReadNumberTest(CSzDataTest *sd, UInt64 *value) {
    Byte firstByte, mask;
    unsigned i;
    UInt32 v;

    SZ_READ_BYTE_TEST(firstByte)
    if ((firstByte & 0x80) == 0) {
        *value = firstByte;
        return SZ_OK;
    }
    SZ_READ_BYTE_TEST(v)
    if ((firstByte & 0x40) == 0) {
        *value = (((UInt32)firstByte & 0x3F) << 8) | v;
        return SZ_OK;
    }
    SZ_READ_BYTE_TEST(mask)
    *value = v | ((UInt32)mask << 8);
    mask = 0x20;
    for (i = 2; i < 8; i++) {
        Byte b;
        if ((firstByte & mask) == 0) {
            const UInt64 highPart = (unsigned)firstByte & (unsigned)(mask - 1);
            *value |= (highPart << (8 * i));
            return SZ_OK;
        }
        SZ_READ_BYTE_TEST(b)
        *value |= ((UInt64)b << (8 * i));
        mask >>= 1;
    }
    return SZ_OK;
}

int main() {
    Byte buf[16];
    CSzDataTest sd;
    UInt64 decoded;
    int errors = 0;

    printf("Testing writeVarInt -> ReadNumber round-trip\n");
    printf("============================================\n\n");

    /* Test 1: Boundary values */
    UInt64 testVals[] = {
        0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x3FFF, 0x4000,
        0xFFFF, 0x1FFFFF, 0x200000, 0xFFFFFF, 0x0FFFFFFF,
        0x10000000, 0xFFFFFFFF, 0x100000000ULL, 0x1FFFFFFFFFFULL,
        0x3FFFFFFFFFULL, 0x7FFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFULL,
        0xFFFFFFFFFFFFFFFFULL
    };
    int numTests = sizeof(testVals) / sizeof(testVals[0]);

    printf("=== Testing Correct (Fixed) Varint Encoding ===\n");
    for (int i = 0; i < numTests; i++) {
        UInt64 v = testVals[i];
        unsigned n = encodeZ7Varint(buf, v);
        sd.Data = buf;
        sd.Size = n;
        int res = ReadNumberTest(&sd, &decoded);
        if (res != SZ_OK || decoded != v) {
            printf("  FAIL: v=%llu (0x%llX) encoded=%u bytes, decoded=%llu, res=%d\n",
                   (unsigned long long)v, (unsigned long long)v, n,
                   (unsigned long long)decoded, res);
            errors++;
        }
    }
    if (errors == 0)
        printf("  All %d values passed!\n", numTests);

    printf("\n=== Testing Original (Buggy) Writer Varint Encoding ===\n");
    int writerErrors = 0;
    for (int i = 0; i < numTests; i++) {
        UInt64 v = testVals[i];
        unsigned n = encodeWriterVarint(buf, v);
        sd.Data = buf;
        sd.Size = n;
        int res = ReadNumberTest(&sd, &decoded);
        if (res != SZ_OK || decoded != v) {
            printf("  FAIL: v=%llu (0x%llX) encoded=%u bytes, decoded=%llu, res=%d\n",
                   (unsigned long long)v, (unsigned long long)v, n,
                   (unsigned long long)decoded, res);
            writerErrors++;
        }
    }
    if (writerErrors == 0)
        printf("  All %d values passed!\n", numTests);

    /* Test 2: Exhaustive testing of 0-65536 */
    printf("\n=== Exhaustive: Correct Encoding 0-65536 ===\n");
    errors = 0;
    for (UInt64 v = 0; v <= 65536; v++) {
        unsigned n = encodeZ7Varint(buf, v);
        sd.Data = buf;
        sd.Size = n;
        int res = ReadNumberTest(&sd, &decoded);
        if (res != SZ_OK || decoded != v) {
            printf("  FAIL at v=%llu\n", (unsigned long long)v);
            errors++;
            if (errors >= 10) { printf("  ... (more errors suppressed)\n"); break; }
        }
    }
    if (errors == 0)
        printf("  All values 0-65536 passed!\n");

    printf("\n=== Exhaustive: Original Writer 0-65536 ===\n");
    writerErrors = 0;
    for (UInt64 v = 0; v <= 65536; v++) {
        unsigned n = encodeWriterVarint(buf, v);
        sd.Data = buf;
        sd.Size = n;
        int res = ReadNumberTest(&sd, &decoded);
        if (res != SZ_OK || decoded != v) {
            printf("  FAIL at v=%llu (0x%llX): encoded=%u bytes, decoded=%llu\n",
                   (unsigned long long)v, (unsigned long long)v, n,
                   (unsigned long long)decoded);
            writerErrors++;
            if (writerErrors >= 15) { printf("  ... (more suppressed)\n"); break; }
        }
    }
    if (writerErrors == 0)
        printf("  All values 0-65536 passed!\n");

    /* Test 3: Full range spot checks */
    printf("\n=== Spot Check: Key breakpoints ===\n");
    UInt64 spotVals[] = {
        16383, 16384,          /* 2-byte vs 3-byte boundary */
        0x1FFFFF, 0x200000,    /* 3-byte vs 4-byte boundary */
        0xFFFFFFF, 0x10000000, /* 4-byte vs 5-byte boundary (ish) */
    };
    int numSpot = sizeof(spotVals) / sizeof(spotVals[0]);

    for (int i = 0; i < numSpot; i++) {
        UInt64 v = spotVals[i];
        printf("  v=%llu (0x%llX):\n", (unsigned long long)v, (unsigned long long)v);

        /* Test correct encoding */
        unsigned n = encodeZ7Varint(buf, v);
        sd.Data = buf; sd.Size = n;
        ReadNumberTest(&sd, &decoded);
        printf("    Fixed: %u bytes, roundtrip=%llu %s\n", n, (unsigned long long)decoded,
               decoded == v ? "OK" : "FAIL");

        /* Test original encoding */
        n = encodeWriterVarint(buf, v);
        sd.Data = buf; sd.Size = n;
        ReadNumberTest(&sd, &decoded);
        printf("    Writer: %u bytes, roundtrip=%llu %s\n", n, (unsigned long long)decoded,
               decoded == v ? "OK" : "FAIL");

        /* Show hex of both encodings */
        printf("    Fixed hex:  ");
        n = encodeZ7Varint(buf, v);
        for (unsigned j = 0; j < n; j++) printf("%02X ", buf[j]);
        printf("\n");
        printf("    Writer hex: ");
        n = encodeWriterVarint(buf, v);
        for (unsigned j = 0; j < n; j++) printf("%02X ", buf[j]);
        printf("\n");
    }

    printf("\n=== Summary ===\n");
    if (writerErrors > 0)
        printf("  Original writer encoding has %d FAILURE(S)!\n", writerErrors);
    else
        printf("  Original writer encoding: all passed\n");

    return writerErrors > 0 ? 1 : 0;
}
