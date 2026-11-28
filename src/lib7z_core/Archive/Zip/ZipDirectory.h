#pragma once

#include "lib7z/io/Stream.h"

#include "C/CpuArch.h"

#include <algorithm>
#include <optional>
#include <vector>

namespace lib7z::archive::detail {

inline constexpr UInt32 kZipLocalSig = 0x04034B50;
inline constexpr UInt32 kZipCentralSig = 0x02014B50;
inline constexpr UInt32 kZipEocdSig = 0x06054B50;
inline constexpr UInt32 kZip64EocdSig = 0x06064B50;
inline constexpr UInt32 kZip64LocatorSig = 0x07064B50;
inline constexpr UInt32 kZipEocdMinSize = 22;
inline constexpr UInt32 kZipEocdMaxComment = 65535;
inline constexpr UInt32 kZipCentralHeaderSize = 46;
inline constexpr UInt32 kZipLocalHeaderSize = 30;

struct ZipDirectory {
    UInt64 baseOffset;
    UInt64 offset;
    UInt64 end;
    UInt64 count;
};

inline auto zipReadAt(io::RandomAccessReader& stream, UInt64 offset, Byte* data, SizeT size) -> bool {
    for (SizeT done = 0; done < size;) {
        auto read = stream.readAt(offset + done, data + done, size - done);
        if (!read || !*read)
            return false;
        done += *read;
    }
    return true;
}

inline auto zipVolumeOffset(io::RandomAccessReader& stream, UInt64 disk, UInt64 offset) -> std::optional<UInt64> {
    return stream.volumeOffset(disk, offset);
}

inline auto validateZipDirectory(io::RandomAccessReader& stream, const ZipDirectory& directory) -> bool {
    if (directory.count > UINT32_MAX || directory.count > (directory.end - directory.offset) / kZipCentralHeaderSize)
        return false;
    UInt64 position = directory.offset;
    for (UInt64 i = 0; i < directory.count; ++i) {
        Byte central[kZipCentralHeaderSize];
        if (directory.end - position < sizeof(central) || !zipReadAt(stream, position, central, sizeof(central)) ||
            GetUi32(central) != kZipCentralSig)
            return false;
        const UInt16 nameSize = GetUi16(central + 28);
        const UInt16 extraSize = GetUi16(central + 30);
        const UInt64 entrySize = sizeof(central) + nameSize + extraSize + GetUi16(central + 32);
        if (entrySize > directory.end - position)
            return false;
        UInt64 unpacked = GetUi32(central + 24);
        UInt64 packed = GetUi32(central + 20);
        UInt64 local = GetUi32(central + 42);
        UInt64 disk = GetUi16(central + 34);
        std::vector<Byte> fields(nameSize + extraSize);
        if (!zipReadAt(stream, position + sizeof(central), fields.data(), fields.size()))
            return false;
        for (SizeT at = nameSize; at < fields.size();) {
            if (fields.size() - at < 4)
                return false;
            const UInt16 id = GetUi16(fields.data() + at);
            const UInt16 size = GetUi16(fields.data() + at + 2);
            at += 4;
            if (size > fields.size() - at)
                return false;
            if (id == 1) {
                SizeT used = 0;
                for (auto* value : {&unpacked, &packed, &local}) {
                    if (*value != UINT32_MAX)
                        continue;
                    if (size - used < 8)
                        return false;
                    *value = GetUi64(fields.data() + at + used);
                    used += 8;
                }
                if (disk == UINT16_MAX) {
                    if (size - used < 4) return false;
                    disk = GetUi32(fields.data() + at + used);
                }
            }
            at += size;
        }
        const auto mapped = zipVolumeOffset(stream, disk, local);
        if (!mapped) return false;
        local = *mapped;
        if (local > directory.offset - directory.baseOffset)
            return false;
        local += directory.baseOffset;
        Byte header[kZipLocalHeaderSize];
        if (directory.offset - local < sizeof(header) || !zipReadAt(stream, local, header, sizeof(header)) ||
            GetUi32(header) != kZipLocalSig || GetUi16(header + 6) != GetUi16(central + 8) ||
            GetUi16(header + 8) != GetUi16(central + 10) || GetUi16(header + 26) != nameSize)
            return false;
        const UInt64 headerSize = sizeof(header) + nameSize + GetUi16(header + 28);
        if (headerSize > directory.offset - local || packed > directory.offset - local - headerSize)
            return false;
        std::vector<Byte> name(nameSize);
        if (!zipReadAt(stream, local + sizeof(header), name.data(), name.size()) ||
            !std::equal(name.begin(), name.end(), fields.begin()))
            return false;
        position += entrySize;
    }
    return position == directory.end;
}

inline auto findZipDirectory(io::RandomAccessReader& stream, UInt64 fileSize) -> std::optional<ZipDirectory> {
    // Bound the EOCD search to a full comment plus 1 MiB of appended data.
    constexpr UInt64 searchLimit = (UInt64{1} << 20) + kZipEocdMaxComment + kZipEocdMinSize;
    if (fileSize < kZipEocdMinSize)
        return {};
    std::vector<Byte> tail(static_cast<SizeT>(std::min(fileSize, searchLimit)));
    const UInt64 start = fileSize - tail.size();
    if (!zipReadAt(stream, start, tail.data(), tail.size()))
        return {};
    std::optional<ZipDirectory> emptyDirectory;
    for (SizeT at = tail.size() - kZipEocdMinSize;; --at) {
        const Byte* end = tail.data() + at;
        if (GetUi32(end) == kZipEocdSig && GetUi16(end + 20) <= tail.size() - at - kZipEocdMinSize &&
            zipVolumeOffset(stream, GetUi16(end + 4), 0) &&
            (GetUi16(end + 4) || GetUi16(end + 8) == GetUi16(end + 10))) {
            UInt64 count = GetUi16(end + 10);
            UInt64 size = GetUi32(end + 12);
            UInt64 offset = GetUi32(end + 16);
            UInt64 disk = GetUi16(end + 6);
            UInt64 centralEnd = start + at;
            std::optional<UInt64> zip64Base;
            bool valid = true;
            if (count == UINT16_MAX || size == UINT32_MAX || offset == UINT32_MAX) {
                valid = false;
                if (at >= 76 && GetUi32(end - 20) == kZip64LocatorSig && zipVolumeOffset(stream, GetUi32(end - 16), 0)) {
                    for (SizeT record = at - 76;; --record) {
                        const Byte* data = tail.data() + record;
                        if (GetUi32(data) == kZip64EocdSig && GetUi64(data + 4) == at - 20 - record - 12 &&
                            zipVolumeOffset(stream, GetUi32(data + 16), 0) &&
                            (GetUi32(data + 16) || GetUi64(data + 24) == GetUi64(data + 32)) &&
                            zipVolumeOffset(stream, GetUi32(end - 16), GetUi64(end - 12)) &&
                            *zipVolumeOffset(stream, GetUi32(end - 16), GetUi64(end - 12)) <= start + record) {
                            centralEnd = start + record;
                            zip64Base = centralEnd - *zipVolumeOffset(stream, GetUi32(end - 16), GetUi64(end - 12));
                            count = GetUi64(data + 32);
                            size = GetUi64(data + 40);
                            offset = GetUi64(data + 48);
                            disk = GetUi32(data + 20);
                            valid = true;
                            break;
                        }
                        if (!record)
                            break;
                    }
                }
            }
            const auto mapped = zipVolumeOffset(stream, disk, offset);
            if (mapped) offset = *mapped;
            if (valid && mapped && size <= centralEnd && offset <= centralEnd - size) {
                ZipDirectory directory{centralEnd - size - offset, centralEnd - size, centralEnd, count};
                if ((!GetUi16(end + 4) || directory.baseOffset == 0) &&
                    (!zip64Base || *zip64Base == directory.baseOffset) && (count || (!size && !offset)) &&
                    validateZipDirectory(stream, directory)) {
                    if (count)
                        return directory;
                    if (!emptyDirectory)
                        emptyDirectory = directory;
                }
            }
        }
        if (!at)
            break;
    }
    return emptyDirectory;
}

} // namespace lib7z::archive::detail
