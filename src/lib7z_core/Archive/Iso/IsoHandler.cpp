// ISO 9660 / Joliet / Rock Ridge with checked directory and continuation data.
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../OpticalReader.h"
#include "CpuArch.h"

#include <cstdio>
#include <map>
#include <unordered_set>

namespace lib7z::archive {
namespace {
constexpr UInt32 kSector = 2048;
auto both32(const Byte* data) -> Result<UInt32> {
    UInt32 value = GetUi32(data);
    if (value != GetBe32(data + 4))
        return ErrorCode::DataError;
    return value;
}
auto both16(const Byte* data) -> Result<UInt16> {
    UInt16 value = GetUi16(data);
    if (value != GetBe16(data + 2))
        return ErrorCode::DataError;
    return value;
}
auto recordingTime(const Byte* data) -> std::optional<FileTime> {
    FileTime value{UInt32(data[0]) + 1900, data[1], data[2], data[3], data[4], data[5], 0};
    auto ticks = time::toNtfs(value);
    int zone = (signed char)data[6];
    if (!ticks || zone < -48 || zone > 52)
        return {};
    Int64 adjusted = (Int64)*ticks - Int64(zone) * 900 * time::kTicksPerSecond;
    if (adjusted < 0)
        return {};
    return time::fromNtfs((UInt64)adjusted);
}
class IsoReader : public OpticalReader {
    bool _joliet = false;
    unsigned _skip = 0;
    std::unordered_set<UInt64> _directories;
    struct Extra {
        std::string name;
        std::optional<UInt32> mode;
        std::optional<FileTime> mtime;
    };
    auto susp(const Byte* data, SizeT size, Extra& extra, unsigned depth, std::unordered_set<UInt64>& seen)
        -> VoidResult {
        if (depth > 16)
            return ErrorCode::DataError;
        SizeT offset = 0;
        while (size - offset >= 4) {
            const Byte* p = data + offset;
            UInt32 length = p[2];
            if (!length && std::all_of(p, data + size, [](Byte b) { return !b; }))
                break;
            if (length < 4 || length > size - offset || p[3] != 1)
                return ErrorCode::DataError;
            if (p[0] == 'N' && p[1] == 'M') {
                if (length < 5 || (p[4] & ~7))
                    return ErrorCode::DataError;
                if (!(p[4] & 6))
                    extra.name.append(reinterpret_cast<const char*>(p + 5), length - 5);
            } else if (p[0] == 'P' && p[1] == 'X') {
                if (length < 36)
                    return ErrorCode::DataError;
                auto mode = both32(p + 4);
                if (!mode)
                    return mode.error();
                extra.mode = mode.value();
            } else if (p[0] == 'T' && p[1] == 'F') {
                if (length < 5)
                    return ErrorCode::DataError;
                SizeT at = 5, step = (p[4] & 128) ? 17 : 7;
                for (unsigned bit = 0; bit < 7; ++bit)
                    if (p[4] & (1u << bit)) {
                        if (step > length - at)
                            return ErrorCode::DataError;
                        if (bit == 1 && step == 7)
                            extra.mtime = recordingTime(p + at);
                        at += step;
                    }
            } else if (p[0] == 'C' && p[1] == 'E') {
                if (length != 28)
                    return ErrorCode::DataError;
                auto block = both32(p + 4), within = both32(p + 12), count = both32(p + 20);
                if (!block || !within || !count)
                    return ErrorCode::DataError;
                if (within.value() >= kSector || !count.value() || count.value() > (1u << 20))
                    return ErrorCode::DataError;
                UInt64 position = UInt64(block.value()) * kSector + within.value();
                if (!seen.insert(position).second)
                    return ErrorCode::DataError;
                std::vector<Byte> more(count.value());
                Z7_TRY(read(position, more.data(), more.size()));
                Z7_TRY(susp(more.data(), more.size(), extra, depth + 1, seen));
            } else if ((p[0] == 'C' && p[1] == 'L') || (p[0] == 'R' && p[1] == 'E') || (p[0] == 'S' && p[1] == 'L'))
                return ErrorCode::Unsupported;
            else if (p[0] == 'S' && p[1] == 'T')
                break;
            offset += length;
        }
        return {};
    }
    auto record(const Byte* data, SizeT available) -> Result<OpticalFile> {
        UInt32 length = data[0];
        if (length < 34 || length > available || length % 2 || !data[32] || 33u + data[32] > length || data[26] ||
            data[27])
            return ErrorCode::DataError;
        auto block = both32(data + 2), size = both32(data + 10);
        auto sequence = both16(data + 28);
        if (!block || !size || !sequence || sequence.value() != 1)
            return ErrorCode::DataError;
        OpticalFile file;
        file.item.isDir = (data[25] & 2) != 0;
        file.item.size = size.value();
        file.item.packedSize = size.value();
        file.item.mTime = recordingTime(data + 18);
        Z7_TRY(addExtent(file, (UInt64(block.value()) + data[1]) * kSector, size.value()));
        SizeT count = data[32];
        bool rockName = false;
        if (count == 1 && (data[33] == 0 || data[33] == 1)) {
            file.item.name = data[33] ? ".." : ".";
            return file;
        }
        if (_joliet) {
            if (count % 2)
                return ErrorCode::DataError;
            std::vector<UInt16> chars(count / 2);
            for (SizeT i = 0; i < chars.size(); ++i)
                chars[i] = GetBe16(data + 33 + i * 2);
            try {
                file.item.name = text::utf16ToUtf8(chars.data(), chars.size());
            } catch (const std::range_error&) { return ErrorCode::DataError; }
        } else {
            file.item.name.assign(reinterpret_cast<const char*>(data + 33), count);
            SizeT start = 33 + count + (count % 2 ? 0 : 1);
            if (start + _skip <= length && start + _skip + 4 <= length) {
                Extra extra;
                std::unordered_set<UInt64> seen;
                Z7_TRY(susp(data + start + _skip, length - start - _skip, extra, 0, seen));
                if (!extra.name.empty()) {
                    file.item.name = extra.name;
                    rockName = true;
                }
                file.item.posixAttrib = extra.mode;
                if (extra.mtime)
                    file.item.mTime = extra.mtime;
            }
        }
        auto version = file.item.name.rfind(';');
        if (!rockName && version != std::string::npos && version + 1 < file.item.name.size() &&
            std::all_of(file.item.name.begin() + version + 1, file.item.name.end(),
                        [](char c) { return c >= '0' && c <= '9'; }))
            file.item.name.erase(version);
        if (!file.item.name.empty() && file.item.name.back() == '.')
            file.item.name.pop_back();
        if (file.item.name.empty() || file.item.name == "." || file.item.name == ".." ||
            file.item.name.find_first_of("/\\") != std::string::npos || file.item.name.find('\0') != std::string::npos)
            return ErrorCode::DataError;
        return file;
    }
    auto directory(const OpticalFile& file, const std::string& path, unsigned depth) -> VoidResult {
        if (depth > 256 || file.extents.size() != 1 || !file.item.size ||
            !_directories.insert(file.extents[0].offset).second)
            return ErrorCode::DataError;
        auto loaded = bytes(file, 64u << 20);
        if (!loaded)
            return loaded.error();
        const auto& data = loaded.value();
        SizeT offset = 0;
        std::vector<OpticalFile> entries;
        bool pending = false;
        std::unordered_set<std::string> names;
        while (offset < data.size()) {
            UInt32 length = data[offset];
            if (!length) {
                SizeT end = std::min(data.size(), (offset / kSector + 1) * kSector);
                if (!std::all_of(data.begin() + offset, data.begin() + end, [](Byte value) { return !value; }))
                    return ErrorCode::DataError;
                offset = end;
                continue;
            }
            if (length > kSector - offset % kSector || length > data.size() - offset)
                return ErrorCode::DataError;
            const Byte* raw = data.data() + offset;
            if (!_joliet && path.empty() && offset == 0 && length >= 41 && raw[32] == 1 && raw[33] == 0 &&
                raw[34] == 'S' && raw[35] == 'P' && raw[36] == 7 && raw[38] == 0xBE && raw[39] == 0xEF)
                _skip = raw[40];
            auto parsed = record(raw, length);
            if (!parsed)
                return parsed.error();
            auto item = std::move(parsed.value());
            offset += length;
            if (item.item.name == "." || item.item.name == "..")
                continue;
            bool more = (raw[25] & 128) != 0;
            if (pending) {
                if (item.item.isDir || item.item.name != entries.back().item.name ||
                    item.item.size > UINT64_MAX - entries.back().item.size)
                    return ErrorCode::DataError;
                entries.back().item.size += item.item.size;
                entries.back().item.packedSize += item.item.size;
                entries.back().extents.insert(entries.back().extents.end(), item.extents.begin(), item.extents.end());
            } else {
                if (!names.insert(item.item.name).second)
                    return ErrorCode::DataError;
                entries.push_back(std::move(item));
            }
            if (more && (entries.back().item.isDir || entries.back().item.size % kSector))
                return ErrorCode::DataError;
            pending = more;
        }
        if (pending)
            return ErrorCode::DataError;
        for (auto& entry : entries) {
            std::string full = path.empty() ? entry.item.name : path + "/" + entry.item.name;
            entry.item.name = full;
            if (_files.size() >= 1000000)
                return ErrorCode::Unsupported;
            OpticalFile listed = entry;
            if (listed.item.isDir)
                listed.item.size = 0;
            _files.push_back(std::move(listed));
            if (entry.item.isDir)
                Z7_TRY(directory(entry, full, depth + 1));
        }
        return {};
    }
    auto parse() -> VoidResult {
        Byte sector[kSector];
        OpticalFile primary, joliet;
        UInt64 primarySize = 0, jolietSize = 0;
        bool terminated = false;
        _joliet = false;
        _skip = 0;
        for (UInt32 index = 16; index < 80; ++index) {
            Z7_TRY(read(UInt64(index) * kSector, sector, kSector));
            if (std::memcmp(sector + 1, "CD001", 5) || sector[6] != 1)
                return ErrorCode::NoArchive;
            Byte type = sector[0];
            if (type == 255) {
                terminated = true;
                break;
            }
            if (type != 1 && type != 2)
                continue;
            auto count = both32(sector + 80);
            auto block = both16(sector + 128);
            if (!count || !block || block.value() != kSector || !count.value())
                return ErrorCode::DataError;
            if (UInt64(count.value()) * kSector > _physical)
                return ErrorCode::UnexpectedEnd;
            bool unicode = type == 2 && sector[88] == 0x25 && sector[89] == 0x2F &&
                           (sector[90] == 0x40 || sector[90] == 0x43 || sector[90] == 0x45);
            if (type == 2 && !unicode)
                continue;
            auto root = record(sector + 156, kSector - 156);
            if (!root || !root.value().item.isDir || root.value().item.name != ".")
                return ErrorCode::DataError;
            if (type == 1) {
                primary = std::move(root.value());
                primarySize = UInt64(count.value()) * kSector;
            } else {
                joliet = std::move(root.value());
                jolietSize = UInt64(count.value()) * kSector;
            }
        }
        if (!terminated || !primarySize)
            return ErrorCode::DataError;
        _joliet = jolietSize != 0;
        _limit = _joliet ? jolietSize : primarySize;
        return directory(_joliet ? joliet : primary, "", 0);
    }

  public:
    auto close() -> void override {
        OpticalReader::close();
        _directories.clear();
        _joliet = false;
        _skip = 0;
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(stream)));
        _directories.clear();
        auto result = parse();
        if (!result) {
            close();
            return result.error();
        }
        _opened = true;
        return {};
    }
};
#include "IsoWriter.h"
struct Register {
    Register() {
        core::ArchiveRegistry::instance().add(
            {ArchiveFormatInfo{
                 "Iso", {"iso", "img"}, "iso", {'C', 'D', '0', '0', '1'}, 0x8001, true, 0, "ISO 9660 / Joliet"},
             [] { return std::make_unique<IsoReader>(); }, [] { return std::make_unique<IsoWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
