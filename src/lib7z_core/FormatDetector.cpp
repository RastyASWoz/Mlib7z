#include "lib7z/core/FormatDetector.h"

#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/Stream.h"

#include "7zCrc.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <vector>

namespace lib7z::core {
namespace {

struct FormatSignature {
    const char* name;
    SizeT offset;
    std::array<Byte, 8> bytes;
    SizeT length;
};

constexpr FormatSignature signatures[] = {
    {"7z", 0, {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 6},
    {"Zip", 0, {'P', 'K', 0x03, 0x04}, 4},
    {"Tar", 257, {'u', 's', 't', 'a', 'r'}, 5},
    {"GZip", 0, {0x1F, 0x8B}, 2},
    {"BZip2", 0, {'B', 'Z', 'h'}, 3},
    {"XZ", 0, {0xFD, '7', 'z', 'X', 'Z', 0x00}, 6},
    {"Rar", 0, {'R', 'a', 'r', '!', 0x1A, 0x07}, 6},
    {"Zstd", 0, {0x28, 0xB5, 0x2F, 0xFD}, 4},
    {"Cab", 0, {'M', 'S', 'C', 'F'}, 4},
    {"Wim", 0, {'M', 'S', 'W', 'I', 'M', 0, 0, 0}, 8},
    {"Rpm", 0, {0xED, 0xAB, 0xEE, 0xDB}, 4},
    {"Ar", 0, {'!', '<', 'a', 'r', 'c', 'h', '>', '\n'}, 8},
    {"Cpio", 0, {'0', '7', '0', '7', '0'}, 5},
    {"Cpio", 0, {0xC7, 0x71}, 2},
    {"Cpio", 0, {0x71, 0xC7}, 2},
    {"Dmg", 0, {'k', 'o', 'l', 'y'}, 4},
};

auto readFullyAt(io::RandomAccessReader& reader, UInt64 offset, Byte* buffer, SizeT length) -> bool {
    SizeT done = 0;
    while (done < length) {
        auto result = reader.readAt(offset + done, buffer + done, length - done);
        if (!result || result.value() == 0)
            return false;
        done += result.value();
    }
    return true;
}

auto readUInt32(const Byte* data) -> UInt32 {
    return UInt32(data[0]) | (UInt32(data[1]) << 8) | (UInt32(data[2]) << 16) | (UInt32(data[3]) << 24);
}

auto valid7zHeader(const Byte* data, SizeT length) -> bool {
    if (length < 32 || data[6] != 0 || data[7] > 4)
        return false;
    static const bool initialized = (CrcGenerateTable(), true);
    (void)initialized;
    return CrcCalc(data + 12, 20) == readUInt32(data + 8);
}

} // namespace

auto FormatDetector::detectEx(io::RandomAccessReader* reader, const std::string& hintExtension) -> DetectionResult {
    if (!reader)
        return {};
    auto size = reader->size();
    if (!size)
        return {};

    std::array<Byte, 262> header{};
    const auto headerSize = static_cast<SizeT>(std::min<UInt64>(size.value(), header.size()));
    if (!readFullyAt(*reader, 0, header.data(), headerSize))
        return {};

    for (const auto& signature : signatures) {
        if (headerSize >= signature.offset + signature.length &&
            std::memcmp(header.data() + signature.offset, signature.bytes.data(), signature.length) == 0)
            return {signature.name, 0};
    }

    // UDIF identifies itself in the final 512-byte trailer.
    if (size.value() >= 512) {
        std::array<Byte, 4> trailer{};
        if (!readFullyAt(*reader, size.value() - 512, trailer.data(), trailer.size()))
            return {};
        if (std::memcmp(trailer.data(), "koly", trailer.size()) == 0)
            return {"Dmg", 0};
    }

    // A bridge image has ISO descriptors before its UDF recognition sequence.
    // Prefer UDF so a damaged UDF tree cannot silently fall back to ISO.
    bool hasIso = false;
    for (UInt64 offset = 0x8001; offset < 0x10000; offset += 0x800) {
        std::array<Byte, 5> identifier{};
        if (size.value() < offset + identifier.size())
            continue;
        if (!readFullyAt(*reader, offset, identifier.data(), identifier.size()))
            return {};
        if (offset == 0x8001 && std::memcmp(identifier.data(), "CD001", 5) == 0)
            hasIso = true;
        for (const auto* udf : {"BEA01", "NSR02", "NSR03", "TEA01"}) {
            if (std::memcmp(identifier.data(), udf, 5) == 0)
                return {"Udf", 0};
        }
    }
    if (hasIso)
        return {"Iso", 0};

    // HFS+, HFSX and HFS wrappers identify the volume at byte 1024.
    if (size.value() >= 1028) {
        std::array<Byte, 4> volume{};
        if (!readFullyAt(*reader, 1024, volume.data(), volume.size()))
            return {};
        if (std::memcmp(volume.data(), "H+\0\4", 4) == 0 || std::memcmp(volume.data(), "HX\0\5", 4) == 0 ||
            (volume[0] == 'B' && volume[1] == 'D'))
            return {"HFS", 0};
    }

    // EOCD has a 22-byte fixed header and at most 65535 bytes of comment.
    // This also recognizes empty ZIPs and ZIPs with a prepended stub.
    constexpr SizeT eocdSize = 22;
    constexpr SizeT maxZipTail = eocdSize + 65535;
    bool hasZipEocd = false;
    if (size.value() >= eocdSize) {
        std::vector<Byte> tail(static_cast<SizeT>(std::min<UInt64>(size.value(), maxZipTail)));
        if (!readFullyAt(*reader, size.value() - tail.size(), tail.data(), tail.size()))
            return {};
        for (SizeT at = tail.size() - eocdSize;; --at) {
            if (std::memcmp(tail.data() + at, "PK\x05\x06", 4) == 0) {
                const SizeT commentSize = tail[at + 20] | (SizeT(tail[at + 21]) << 8);
                if (commentSize == tail.size() - at - eocdSize) {
                    const UInt64 eocdOffset = size.value() - tail.size() + at;
                    const UInt64 cdSize = readUInt32(tail.data() + at + 12);
                    const UInt64 cdOffset = readUInt32(tail.data() + at + 16);
                    // Some ZIP producers already store physical offsets that
                    // include the prefix; these need the original stream.
                    if (cdSize + cdOffset == eocdOffset)
                        return {"Zip", 0};
                    if (cdSize + cdOffset < eocdOffset) {
                        const UInt64 baseOffset = eocdOffset - (cdSize + cdOffset);
                        std::array<Byte, 4> localHeader{};
                        if (!readFullyAt(*reader, baseOffset, localHeader.data(), localHeader.size()))
                            return {};
                        if (std::memcmp(localHeader.data(), "PK\x03\x04", 4) == 0)
                            return {"Zip", baseOffset};
                    }
                    hasZipEocd = true;
                    break;
                }
            }
            if (at == 0)
                break;
        }
    }

    // Overlap chunks so a signature or the complete 7z start header can cross
    // a read boundary. Keep memory use bounded independently of file size.
    constexpr UInt64 maxWindow = UInt64{64} << 20;
    constexpr SizeT chunkSize = 64 * 1024;
    constexpr SizeT overlap = 31;
    const UInt64 windowSize = std::min(size.value(), maxWindow);
    std::vector<Byte> chunk(static_cast<SizeT>(std::min<UInt64>(windowSize, chunkSize)));
    for (UInt64 start = 0; start < windowSize;) {
        const auto length = static_cast<SizeT>(std::min<UInt64>(windowSize - start, chunk.size()));
        if (!readFullyAt(*reader, start, chunk.data(), length))
            return {};
        const bool lastChunk = start + length == windowSize;
        const SizeT candidates = lastChunk ? length : length - overlap;
        for (SizeT at = 0; at < candidates; ++at) {
            if (start + at == 0)
                continue;
            const auto* data = chunk.data() + at;
            const SizeT remaining = length - at;
            if (remaining >= 6 && std::memcmp(data, signatures[0].bytes.data(), 6) == 0 &&
                valid7zHeader(data, remaining))
                return {"7z", start + at};
            if (remaining >= 6 && std::memcmp(data, "Rar!\x1A\x07", 6) == 0)
                return {"Rar", start + at};
            if (remaining >= 4 && std::memcmp(data, "PK\x03\x04", 4) == 0)
                return {"Zip", start + at};
        }
        if (lastChunk)
            break;
        start += length - overlap;
    }
    if (hasZipEocd)
        return {"Zip", 0};

    std::string extension = hintExtension;
    if (!extension.empty() && extension.front() == '.')
        extension.erase(0, 1);
    std::transform(extension.begin(), extension.end(), extension.begin(),
                   [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
    if (extension.empty())
        return {};

    const auto* entry = ArchiveRegistry::instance().findByExtension(extension);
    if (entry && entry->createReader)
        return {entry->info.name, 0};
    return {};
}

auto FormatDetector::detect(io::RandomAccessReader* reader, const std::string& hintExtension) -> std::string {
    return detectEx(reader, hintExtension).format;
}

} // namespace lib7z::core
