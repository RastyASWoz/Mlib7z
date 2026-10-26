// Standard RAR3 filters retained from the upstream scalar algorithm reference.
// According to the unRAR license, this code must not be used for RAR encoding.
#ifndef LIB7Z_RAR3_FILTERS_H
#define LIB7Z_RAR3_FILTERS_H
#include "CpuArch.h"

#include <cstdlib>
#include <cstring>
namespace lib7z::codec::rar3 {
static void E8E9Decode(Byte* data, UInt32 dataSize, UInt32 fileOffset, bool e9) {
    if (dataSize <= 4)
        return;
    dataSize -= 4;
    const UInt32 kFileSize = 0x1000000;
    const Byte cmpMask = (Byte)(e9 ? 0xFE : 0xFF);
    for (UInt32 curPos = 0; curPos < dataSize;) {
        curPos++;
        if (((*data++) & cmpMask) == 0xE8) {
            UInt32 offset = curPos + fileOffset;
            UInt32 addr = GetUi32(data);
            if (addr < kFileSize) {
                SetUi32(data, addr - offset);
            } else if ((addr & 0x80000000) != 0 && ((addr + offset) & 0x80000000) == 0) {
                SetUi32(data, addr + kFileSize);
            }
            data += 4;
            curPos += 4;
        }
    }
}

static void ItaniumDecode(Byte* data, UInt32 dataSize, UInt32 fileOffset) {
    if (dataSize <= 21)
        return;
    fileOffset >>= 4;
    dataSize -= 21;
    dataSize += 15;
    dataSize >>= 4;
    dataSize += fileOffset;
    do {
        unsigned m = ((UInt32)0x334B0000 >> (data[0] & 0x1E)) & 3;
        if (m) {
            m++;
            do {
                Byte* p = data + ((size_t)m * 5 - 8);
                if (((p[3] >> m) & 15) == 5) {
                    const UInt32 kMask = 0xFFFFF;
                    // UInt32 raw = ((UInt32)p[0]) | ((UInt32)p[1] << 8) | ((UInt32)p[2] << 16);
                    UInt32 raw = GetUi32(p);
                    UInt32 v = raw >> m;
                    v -= fileOffset;
                    v &= kMask;
                    raw &= ~(kMask << m);
                    raw |= (v << m);
                    // p[0] = (Byte)raw; p[1] = (Byte)(raw >> 8); p[2] = (Byte)(raw >> 16);
                    SetUi32(p, raw);
                }
            } while (++m <= 4);
        }
        data += 16;
    } while (++fileOffset != dataSize);
}

static void DeltaDecode(Byte* data, UInt32 dataSize, UInt32 numChannels) {
    UInt32 srcPos = 0;
    const UInt32 border = dataSize * 2;
    for (UInt32 curChannel = 0; curChannel < numChannels; curChannel++) {
        Byte prevByte = 0;
        for (UInt32 destPos = dataSize + curChannel; destPos < border; destPos += numChannels)
            data[destPos] = (prevByte = (Byte)(prevByte - data[srcPos++]));
    }
}

static void RgbDecode(Byte* srcData, UInt32 dataSize, UInt32 width, UInt32 posR) {
    Byte* destData = srcData + dataSize;
    const UInt32 kNumChannels = 3;

    for (UInt32 curChannel = 0; curChannel < kNumChannels; curChannel++) {
        Byte prevByte = 0;

        for (UInt32 i = curChannel; i < dataSize; i += kNumChannels) {
            unsigned predicted;
            if (i < width)
                predicted = prevByte;
            else {
                const unsigned upperLeftByte = destData[i - width];
                const unsigned upperByte = destData[i - width + 3];
                predicted = prevByte + upperByte - upperLeftByte;
                const int pa = abs((int)(predicted - prevByte));
                const int pb = abs((int)(predicted - upperByte));
                const int pc = abs((int)(predicted - upperLeftByte));
                if (pa <= pb && pa <= pc)
                    predicted = prevByte;
                else if (pb <= pc)
                    predicted = upperByte;
                else
                    predicted = upperLeftByte;
            }
            destData[i] = prevByte = (Byte)(predicted - *(srcData++));
        }
    }
    if (dataSize < 3)
        return;
    const UInt32 border = dataSize - 2;
    for (UInt32 i = posR; i < border; i += 3) {
        const Byte g = destData[i + 1];
        destData[i] = (Byte)(destData[i] + g);
        destData[i + 2] = (Byte)(destData[i + 2] + g);
    }
}

#define my_abs(x) (unsigned)abs(x)

static void AudioDecode(Byte* srcData, UInt32 dataSize, UInt32 numChannels) {
    Byte* destData = srcData + dataSize;
    for (UInt32 curChannel = 0; curChannel < numChannels; curChannel++) {
        UInt32 prevByte = 0, prevDelta = 0, dif[7];
        Int32 D1 = 0, D2 = 0, D3;
        Int32 K1 = 0, K2 = 0, K3 = 0;
        memset(dif, 0, sizeof(dif));

        for (UInt32 i = curChannel, byteCount = 0; i < dataSize; i += numChannels, byteCount++) {
            D3 = D2;
            D2 = (Int32)prevDelta - D1;
            D1 = (Int32)prevDelta;

            UInt32 predicted = (UInt32)((Int32)(8 * prevByte) + K1 * D1 + K2 * D2 + K3 * D3);
            predicted = (predicted >> 3) & 0xFF;

            const UInt32 curByte = *(srcData++);

            predicted -= curByte;
            destData[i] = (Byte)predicted;
            prevDelta = (UInt32)(Int32)(signed char)(predicted - prevByte);
            prevByte = predicted;

            const Int32 D = ((Int32)(signed char)curByte) * 8;

            dif[0] += my_abs(D);
            dif[1] += my_abs(D - D1);
            dif[2] += my_abs(D + D1);
            dif[3] += my_abs(D - D2);
            dif[4] += my_abs(D + D2);
            dif[5] += my_abs(D - D3);
            dif[6] += my_abs(D + D3);

            if ((byteCount & 0x1F) == 0) {
                UInt32 minDif = dif[0], numMinDif = 0;
                dif[0] = 0;
                for (unsigned j = 1; j < Z7_ARRAY_SIZE(dif); j++) {
                    if (dif[j] < minDif) {
                        minDif = dif[j];
                        numMinDif = j;
                    }
                    dif[j] = 0;
                }
                switch (numMinDif) {
                case 1:
                    if (K1 >= -16)
                        K1--;
                    break;
                case 2:
                    if (K1 < 16)
                        K1++;
                    break;
                case 3:
                    if (K2 >= -16)
                        K2--;
                    break;
                case 4:
                    if (K2 < 16)
                        K2++;
                    break;
                case 5:
                    if (K3 >= -16)
                        K3--;
                    break;
                case 6:
                    if (K3 < 16)
                        K3++;
                    break;
                }
            }
        }
    }
}

} // namespace lib7z::codec::rar3
#endif
