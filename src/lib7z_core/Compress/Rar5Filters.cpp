// Rar5Filters.cpp - RAR5 filter implementations
// Filters: Delta, E8/E9, ARM branch instruction

#include "lib7z/codec/Coder.h"

#include "CpuArch.h"

#include <cstring>

namespace lib7z::codec {

// Filter type constants
static constexpr unsigned FILTER_DELTA = 0;
static constexpr unsigned FILTER_E8 = 1;
static constexpr unsigned FILTER_E8E9 = 2;
static constexpr unsigned FILTER_ARM = 3;
static constexpr UInt32 kFileSize = (UInt32)1 << 24;

// Helper functions for reading/writing little-endian
inline UInt32 readU32LE(const Byte* p) {
    return ((UInt32)p[0]) | (((UInt32)p[1]) << 8) | (((UInt32)p[2]) << 16) | (((UInt32)p[3]) << 24);
}

inline void writeU32LE(Byte* p, UInt32 v) {
    p[0] = (Byte)v;
    p[1] = (Byte)(v >> 8);
    p[2] = (Byte)(v >> 16);
    p[3] = (Byte)(v >> 24);
}

// Delta decode filter
static void applyDeltaDecode(Byte* dst, const Byte* src, SizeT size, unsigned numChannels) {
    SizeT position = 0;
    for (unsigned channel = 0; channel < numChannels; ++channel) {
        Byte previous = 0;
        for (SizeT i = channel; i < size; i += numChannels)
            dst[i] = previous = (Byte)(previous - src[position++]);
    }
}

// E8/E9 filter for x86 branch instructions
static void applyE8Filter(Byte* data, SizeT size, UInt64 filePos, bool isE8E9) {
    if (size < 5)
        return;

    for (SizeT position = 0; position + 4 < size; ++position) {
        Byte opcode = data[position];
        if (isE8E9 ? ((opcode & 0xFE) == 0xE8) : (opcode == 0xE8)) {
            UInt32 offset = (UInt32)((filePos + position + 1) & (kFileSize - 1));
            UInt32 address = readU32LE(data + position + 1);
            if (address < kFileSize)
                address -= offset;
            else if (address > ~offset)
                address += kFileSize;
            writeU32LE(data + position + 1, address);
            position += 4;
        }
    }
}

// ARM branch filter
static void applyARMFilter(Byte* data, SizeT size, UInt64 filePos) {
    if (size < 4)
        return;

    for (SizeT position = 0; position + 4 <= size; position += 4) {
        if (data[position + 3] == 0xEB) {
            UInt32 value = readU32LE(data + position) - ((UInt32)(filePos + position) >> 2);
            writeU32LE(data + position, (value & 0xFFFFFF) | 0xEB000000);
        }
    }
}

// Public API
bool applyRar5Filter(unsigned filterType, Byte* data, SizeT size, UInt64 filePos, unsigned channels, Byte* output) {
    if (size == 0)
        return true;

    switch (filterType) {
    case FILTER_DELTA:
        if (!output || channels < 1 || channels > 256)
            return false;
        applyDeltaDecode(output, data, size, channels);
        return true;

    case FILTER_E8:
        applyE8Filter(data, size, filePos, false);
        return true;

    case FILTER_E8E9:
        applyE8Filter(data, size, filePos, true);
        return true;

    case FILTER_ARM:
        applyARMFilter(data, size, filePos);
        return true;

    default:
        return false;
    }
}

} // namespace lib7z::codec
