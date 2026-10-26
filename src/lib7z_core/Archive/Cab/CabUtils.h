#ifndef MLIB7Z_CAB_UTILS_H
#define MLIB7Z_CAB_UTILS_H
#include "CpuArch.h"
namespace lib7z::archive {
// Cabinet's XOR checksum uses little-endian words and a big-endian short tail.
inline UInt32 cabChecksum(const Byte* data, SizeT size) {
    UInt32 result = 0;
    while (size >= 4) {
        result ^= GetUi32(data);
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
