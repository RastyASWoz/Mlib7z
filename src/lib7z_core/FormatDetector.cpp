#include "lib7z/core/FormatDetector.h"

#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/Stream.h"

#include "7zCrc.h"
#include "Archive/Zip/ZipDirectory.h"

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

auto peOverlayOffset(io::RandomAccessReader& reader, UInt64 fileSize) -> std::optional<UInt64> {
    std::array<Byte, 64> dos{};
    if (fileSize < dos.size() || !readFullyAt(reader, 0, dos.data(), dos.size()) || dos[0] != 'M' || dos[1] != 'Z')
        return {};
    const UInt64 pe = readUInt32(dos.data() + 60);
    std::array<Byte, 24> coff{};
    if (pe > fileSize || fileSize - pe < coff.size() || !readFullyAt(reader, pe, coff.data(), coff.size()) ||
        std::memcmp(coff.data(), "PE\0\0", 4))
        return {};
    const UInt64 sections = coff[6] | (UInt64(coff[7]) << 8);
    const UInt64 optional = coff[20] | (UInt64(coff[21]) << 8);
    const UInt64 table = pe + 24 + optional;
    if (table > fileSize || sections > (fileSize - table) / 40)
        return {};
    UInt64 overlay = table + sections * 40;
    for (UInt64 i = 0; i < sections; ++i) {
        std::array<Byte, 40> section{};
        if (!readFullyAt(reader, table + i * 40, section.data(), section.size())) return {};
        const UInt64 end = UInt64(readUInt32(section.data() + 20)) + readUInt32(section.data() + 16);
        if (end > fileSize) return {};
        overlay = std::max(overlay, end);
    }
    return sections && overlay < fileSize ? std::optional<UInt64>{overlay} : std::nullopt;
}

auto findEmbeddedRarOffset(io::RandomAccessReader& reader, UInt64 maxScanBytes) -> std::optional<UInt64> {
    auto size = reader.size();
    if (!size) return {};
    auto scan = [&](UInt64 begin, UInt64 end) -> std::optional<UInt64> {
        std::array<Byte, 65536> bytes{};
        for (UInt64 pos = begin; pos < end;) {
            const auto length = static_cast<SizeT>(std::min<UInt64>(bytes.size(), end - pos));
            if (!readFullyAt(reader, pos, bytes.data(), length)) return {};
            for (SizeT i = 0; i + 7 <= length; ++i)
                if (!std::memcmp(bytes.data() + i, "Rar!\x1a\x07", 6) && bytes[i + 6] <= 1)
                    return pos + i;
            if (length <= 7) break;
            pos += length - 7;
        }
        return {};
    };
    if (auto overlay = peOverlayOffset(reader, *size))
        if (auto offset = scan(*overlay, *overlay + std::min<UInt64>(*size - *overlay, 256 * 1024)))
            return offset;
    return scan(0, std::min(*size, maxScanBytes));
}

auto FormatDetector::detectCandidates(io::RandomAccessReader* reader, const std::string& hintExtension)
    -> std::vector<DetectionResult> {
    std::vector<DetectionResult> results;
    auto add = [&](const std::string& format, UInt64 offset) {
        if (results.size() < 4 && std::none_of(results.begin(), results.end(), [&](const auto& item) {
                return item.format == format && item.baseOffset == offset;
            }))
            results.push_back({format, offset});
    };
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
            add(signature.name, 0);
    }

    // UDIF identifies itself in the final 512-byte trailer.
    if (size.value() >= 512) {
        std::array<Byte, 4> trailer{};
        if (!readFullyAt(*reader, size.value() - 512, trailer.data(), trailer.size()))
            return {};
        if (std::memcmp(trailer.data(), "koly", trailer.size()) == 0)
            add("Dmg", 0);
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
                add("Udf", 0);
        }
    }
    if (hasIso && std::none_of(results.begin(), results.end(), [](const auto& item) { return item.format == "Udf"; }))
        add("Iso", 0);

    // HFS+, HFSX and HFS wrappers identify the volume at byte 1024.
    if (size.value() >= 1028) {
        std::array<Byte, 4> volume{};
        if (!readFullyAt(*reader, 1024, volume.data(), volume.size()))
            return {};
        if (std::memcmp(volume.data(), "H+\0\4", 4) == 0 || std::memcmp(volume.data(), "HX\0\5", 4) == 0 ||
            (volume[0] == 'B' && volume[1] == 'D'))
            add("HFS", 0);
    }

    if (auto directory = archive::detail::findZipDirectory(*reader, size.value()))
        add("Zip", directory->baseOffset);

    bool overlayFound = false;
    auto scan = [&](UInt64 begin, UInt64 end, bool pe) {
        constexpr SizeT chunkSize = 64 * 1024;
        constexpr SizeT overlap = 31;
        std::vector<Byte> chunk(static_cast<SizeT>(std::min<UInt64>(end - begin, chunkSize)));
        for (UInt64 start = begin; start < end && results.size() < 4;) {
            const auto length = static_cast<SizeT>(std::min<UInt64>(end - start, chunk.size()));
            if (!readFullyAt(*reader, start, chunk.data(), length))
                break;
            const bool last = start + length == end;
            const SizeT count = last ? length : length - overlap;
            for (SizeT at = 0; at < count && results.size() < 4; ++at) {
                if (!start && !at) continue;
                const auto* data = chunk.data() + at;
                const auto remaining = length - at;
                const char* format = nullptr;
                if (remaining >= 6 && std::memcmp(data, signatures[0].bytes.data(), 6) == 0 && valid7zHeader(data, remaining))
                    format = "7z";
                else if (remaining >= 7 && std::memcmp(data, "Rar!\x1a\x07", 6) == 0 && data[6] <= 1)
                    format = "Rar";
                else if (pe && remaining >= 4 && std::memcmp(data, "PK\x03\x04", 4) == 0)
                    format = "Zip";
                else if (pe && remaining >= 4 && std::memcmp(data, "MSCF", 4) == 0)
                    format = "Cab";
                if (format) {
                    add(format, start + at);
                    if (pe) overlayFound = true;
                }
            }
            if (last) break;
            start += length - overlap;
        }
    };
    if (auto overlay = peOverlayOffset(*reader, size.value()))
        scan(*overlay, *overlay + std::min<UInt64>(size.value() - *overlay, 256 * 1024), true);
    if (!overlayFound)
        scan(0, std::min<UInt64>(size.value(), UInt64{64} << 20), false);

    if (results.empty()) {
        std::vector<Byte> probe(static_cast<SizeT>(std::min<UInt64>(size.value(), (1u << 20) + 28u)));
        if (readFullyAt(*reader, 0, probe.data(), probe.size()))
            if (const auto* entry = ArchiveRegistry::instance().findBySignature(probe.data(), probe.size()))
                add(entry->info.name, 0);
    }
    std::string extension = hintExtension;
    if (!extension.empty() && extension.front() == '.')
        extension.erase(0, 1);
    std::transform(extension.begin(), extension.end(), extension.begin(),
                   [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
    if (extension.empty() || !results.empty())
        return results;

    const auto* entry = ArchiveRegistry::instance().findByExtension(extension);
    if (entry && entry->createReader)
        add(entry->info.name, 0);
    return results;
}

auto FormatDetector::detectEx(io::RandomAccessReader* reader, const std::string& hintExtension) -> DetectionResult {
    const auto candidates = detectCandidates(reader, hintExtension);
    return candidates.empty() ? DetectionResult{} : candidates.front();
}

auto FormatDetector::detect(io::RandomAccessReader* reader, const std::string& hintExtension) -> std::string {
    return detectEx(reader, hintExtension).format;
}

} // namespace lib7z::core
