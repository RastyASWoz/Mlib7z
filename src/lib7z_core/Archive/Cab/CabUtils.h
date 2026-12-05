#ifndef MLIB7Z_CAB_UTILS_H
#define MLIB7Z_CAB_UTILS_H
#include "CpuArch.h"
namespace lib7z::archive {
// Cabinet's XOR checksum uses little-endian words and a big-endian short tail.
inline UInt32 cabChecksum(const Byte* data, SizeT size) {
    UInt32 result = 0;
    while (size >= 4) {
        // CFDATA lengths are stored as UInt16. Read their bytes without
        // aliasing them through GetUi32's UInt32 pointer under GCC LTO.
        result ^= UInt32(data[0]) | (UInt32(data[1]) << 8) |
                  (UInt32(data[2]) << 16) | (UInt32(data[3]) << 24);
        data += 4;
        size -= 4;
    }
    UInt32 tail = 0;
    while (size--)
        tail = (tail << 8) | *data++;
    return result ^ tail;
}
} // namespace lib7z::archive
#endif
