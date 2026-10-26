#ifndef LIB7Z_TEXT_UTF_H
#define LIB7Z_TEXT_UTF_H
#include "lib7z/types.h"

#include <stdexcept>
#include <string>
#include <vector>

namespace lib7z::text {
inline auto utf8ToUtf16(const std::string& input) -> std::u16string {
    std::u16string output;
    for (size_t i = 0; i < input.size();) {
        UInt32 first = (unsigned char)input[i++], value = first;
        unsigned count = 0;
        UInt32 minimum = 0;
        if (first >= 0xC2 && first <= 0xDF) {
            count = 1;
            value &= 31;
            minimum = 0x80;
        } else if (first >= 0xE0 && first <= 0xEF) {
            count = 2;
            value &= 15;
            minimum = 0x800;
        } else if (first >= 0xF0 && first <= 0xF4) {
            count = 3;
            value &= 7;
            minimum = 0x10000;
        } else if (first >= 0x80)
            throw std::range_error("Invalid UTF-8");
        if (count > input.size() - i)
            throw std::range_error("Truncated UTF-8");
        for (unsigned j = 0; j < count; ++j) {
            UInt32 next = (unsigned char)input[i++];
            if ((next & 0xC0) != 0x80)
                throw std::range_error("Invalid UTF-8 continuation");
            value = (value << 6) | (next & 63);
        }
        if (value < minimum || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF))
            throw std::range_error("Invalid Unicode scalar");
        if (value < 0x10000)
            output.push_back((char16_t)value);
        else {
            value -= 0x10000;
            output.push_back((char16_t)(0xD800 + (value >> 10)));
            output.push_back((char16_t)(0xDC00 + (value & 1023)));
        }
    }
    return output;
}
inline auto utf16ToUtf8(const UInt16* input, size_t length) -> std::string {
    std::string output;
    for (size_t i = 0; i < length; ++i) {
        UInt32 value = input[i];
        if (value >= 0xD800 && value <= 0xDBFF) {
            if (++i == length || input[i] < 0xDC00 || input[i] > 0xDFFF)
                throw std::range_error("Invalid UTF-16 pair");
            value = 0x10000 + ((value - 0xD800) << 10) + input[i] - 0xDC00;
        } else if (value >= 0xDC00 && value <= 0xDFFF)
            throw std::range_error("Unpaired UTF-16 surrogate");
        if (value < 0x80)
            output.push_back((char)value);
        else if (value < 0x800) {
            output.push_back((char)(0xC0 | (value >> 6)));
            output.push_back((char)(0x80 | (value & 63)));
        } else if (value < 0x10000) {
            output.push_back((char)(0xE0 | (value >> 12)));
            output.push_back((char)(0x80 | ((value >> 6) & 63)));
            output.push_back((char)(0x80 | (value & 63)));
        } else {
            output.push_back((char)(0xF0 | (value >> 18)));
            output.push_back((char)(0x80 | ((value >> 12) & 63)));
            output.push_back((char)(0x80 | ((value >> 6) & 63)));
            output.push_back((char)(0x80 | (value & 63)));
        }
    }
    return output;
}
inline auto cp437ToUtf8(const std::string& input) -> std::string {
    static const UInt16 extended[] = {
        0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE,
        0x00EC, 0x00C4, 0x00C5, 0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9, 0x00FF, 0x00D6,
        0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192, 0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA,
        0x00BA, 0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB, 0x2591, 0x2592, 0x2593, 0x2502,
        0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510, 0x2514,
        0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F, 0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550,
        0x256C, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C,
        0x2588, 0x2584, 0x258C, 0x2590, 0x2580, 0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
        0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229, 0x2261, 0x00B1, 0x2265, 0x2264, 0x2320,
        0x2321, 0x00F7, 0x2248, 0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
    };
    std::vector<UInt16> characters;
    for (unsigned char value : input)
        characters.push_back(value < 128 ? value : extended[value - 128]);
    return utf16ToUtf8(characters.data(), characters.size());
}
inline auto passwordBytes(const std::string& password) -> std::vector<Byte> {
    std::vector<Byte> result;
    for (char16_t value : utf8ToUtf16(password)) {
        result.push_back((Byte)value);
        result.push_back((Byte)(value >> 8));
    }
    return result;
}
} // namespace lib7z::text
#endif
