// UDF physical partitions: validated ECMA-167 tags, FE/EFE and short/long/inline ADs.
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../OpticalReader.h"
#include "CpuArch.h"

#include <map>
#include <unordered_set>
namespace lib7z::archive {
namespace {
UInt16 crc16(const Byte* data, SizeT size) {
    UInt16 crc = 0;
    for (SizeT i = 0; i < size; ++i) {
        crc ^= UInt16(data[i]) << 8;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (UInt16)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
    }
    return crc;
}
auto tag(const Byte* data, SizeT size, UInt32 location) -> Result<UInt16> {
    if (size < 16)
        return ErrorCode::UnexpectedEnd;
    unsigned checksum = 0;
    for (unsigned i = 0; i < 16; ++i)
        if (i != 4)
            checksum += data[i];
    UInt32 length = GetUi16(data + 10);
    if ((Byte)checksum != data[4] || data[5] || (GetUi16(data + 2) != 2 && GetUi16(data + 2) != 3) ||
        GetUi32(data + 12) != location)
        return ErrorCode::DataError;
    if (length > size - 16 || crc16(data + 16, length) != GetUi16(data + 8))
        return ErrorCode::CRCError;
    UInt16 id = GetUi16(data);
    UInt32 minimum = id == 2 ? 16 : id == 5 ? 180 : id == 6 ? 424 : id == 256 ? 400 : 0;
    if (length < minimum)
        return ErrorCode::DataError;
    return id;
}
auto timestamp(const Byte* data) -> std::optional<FileTime> {
    UInt16 field = GetUi16(data);
    int zone = field & 0xFFF;
    if (zone & 0x800)
        zone -= 4096;
    FileTime value{GetUi16(data + 2),
                   data[4],
                   data[5],
                   data[6],
                   data[7],
                   data[8],
                   UInt32(data[9]) * 100000 + UInt32(data[10]) * 1000 + UInt32(data[11]) * 10};
    if (data[9] > 99 || data[10] > 99 || data[11] > 99)
        return {};
    auto ticks = time::toNtfs(value);
    if (!ticks)
        return {};
    if (zone == -2048)
        zone = 0;
    if (zone < -1440 || zone > 1440)
        return {};
    Int64 adjusted = (Int64)*ticks - Int64(zone) * 60 * time::kTicksPerSecond;
    if (adjusted < 0)
        return {};
    return time::fromNtfs((UInt64)adjusted);
}
auto dstring(const Byte* data, SizeT size) -> Result<std::string> {
    if (size < 2)
        return ErrorCode::DataError;
    std::vector<UInt16> values;
    if (data[0] == 8) {
        for (SizeT i = 1; i < size; ++i)
            values.push_back(data[i]);
    } else if (data[0] == 16) {
        if ((size - 1) % 2)
            return ErrorCode::DataError;
        for (SizeT i = 1; i < size; i += 2)
            values.push_back(GetBe16(data + i));
    } else
        return ErrorCode::DataError;
    try {
        auto result = text::utf16ToUtf8(values.data(), values.size());
        if (result.empty() || result.find('\0') != std::string::npos || result == "." || result == ".." ||
            result.find_first_of("/\\") != std::string::npos)
            return ErrorCode::DataError;
        return result;
    } catch (const std::range_error&) { return ErrorCode::DataError; }
}
struct Address {
    UInt32 block, length;
    UInt16 partition;
};
auto address(const Byte* data) -> Address {
    return {GetUi32(data + 4), GetUi32(data) & 0x3FFFFFFF, GetUi16(data + 8)};
}
class UdfReader : public OpticalReader {
    struct Partition {
        UInt32 start, length;
    };
    UInt32 _block = 0;
    std::map<UInt16, Partition> _partitions;
    std::vector<UInt16> _maps;
    std::unordered_set<UInt64> _visited;
    auto physical(UInt16 reference, UInt32 block, UInt64 bytes) -> Result<UInt64> {
        if (reference >= _maps.size())
            return ErrorCode::DataError;
        auto found = _partitions.find(_maps[reference]);
        if (found == _partitions.end())
            return ErrorCode::DataError;
        const auto& part = found->second;
        if (block >= part.length || bytes > UInt64(part.length - block) * _block)
            return ErrorCode::DataError;
        return (UInt64(part.start) + block) * _block;
    }
    auto descriptor(Address at) -> Result<std::vector<Byte>> {
        if (!at.length || at.length > (1u << 20))
            return ErrorCode::Unsupported;
        auto offset = physical(at.partition, at.block, at.length);
        if (!offset)
            return offset.error();
        std::vector<Byte> bytes(at.length);
        Z7_TRY(read(offset.value(), bytes.data(), bytes.size()));
        auto checked = tag(bytes.data(), bytes.size(), at.block);
        if (!checked)
            return checked.error();
        return bytes;
    }
    auto allocations(OpticalFile& file, const Byte* data, SizeT size, unsigned kind, UInt16 partition, unsigned depth,
                     std::unordered_set<UInt64>& seen) -> VoidResult {
        if (depth > 64)
            return ErrorCode::DataError;
        SizeT width = kind == 0 ? 8 : kind == 1 ? 16 : 0;
        if (!width)
            return ErrorCode::Unsupported;
        if (size % width)
            return ErrorCode::DataError;
        for (SizeT i = 0; i < size; i += width) {
            const Byte* entry = data + i;
            UInt32 raw = GetUi32(entry), length = raw & 0x3FFFFFFF, block = GetUi32(entry + 4), type = raw >> 30;
            UInt16 reference = kind == 0 ? partition : GetUi16(entry + 8);
            if (!length)
                continue;
            if (type == 3) {
                if (i + width != size)
                    return ErrorCode::DataError;
                UInt64 key = (UInt64(reference) << 32) | block;
                if (!seen.insert(key).second)
                    return ErrorCode::DataError;
                auto next = descriptor({block, length, reference});
                if (!next)
                    return next.error();
                const auto& bytes = next.value();
                if (bytes.size() < 24 || GetUi16(bytes.data()) != 258)
                    return ErrorCode::DataError;
                UInt32 count = GetUi32(bytes.data() + 20);
                if (count > bytes.size() - 24 || count + 24 > 16u + GetUi16(bytes.data() + 10))
                    return ErrorCode::DataError;
                Z7_TRY(allocations(file, bytes.data() + 24, count, kind, reference, depth + 1, seen));
            } else {
                bool zero = type != 0;
                UInt64 offset = 0;
                if (!zero || type == 1) {
                    auto mapped = physical(reference, block, length);
                    if (!mapped)
                        return mapped.error();
                    offset = mapped.value();
                }
                Z7_TRY(addExtent(file, offset, length, zero));
                if (!zero)
                    file.item.packedSize += length;
            }
        }
        return {};
    }
    auto file(Address at) -> Result<OpticalFile> {
        auto loaded = descriptor(at);
        if (!loaded)
            return loaded.error();
        const auto& bytes = loaded.value();
        const Byte* data = bytes.data();
        UInt16 kind = GetUi16(data);
        bool extended = kind == 266;
        SizeT base = extended ? 216 : 176;
        if ((kind != 261 && !extended) || bytes.size() < base || GetUi16(data + 20) != 4)
            return ErrorCode::Unsupported;
        Byte type = data[27];
        if (type != 4 && type != 5 && type != 249)
            return ErrorCode::Unsupported;
        UInt16 flags = GetUi16(data + 34) & 7;
        OpticalFile result;
        result.item.isDir = type == 4;
        result.item.size = GetUi64(data + 56);
        if (result.item.size > INT64_MAX)
            return ErrorCode::Unsupported;
        result.item.mTime = timestamp(data + (extended ? 92 : 84));
        result.item.aTime = timestamp(data + (extended ? 80 : 72));
        if (extended)
            result.item.cTime = timestamp(data + 104);
        result.item.inode = GetUi64(data + (extended ? 200 : 160));
        UInt32 permissions = GetUi32(data + 44);
        result.item.posixAttrib = (result.item.isDir ? 0040000 : 0100000) | (permissions & 7) |
                                  ((permissions >> 2) & 070) | ((permissions >> 4) & 0700);
        UInt32 uid = GetUi32(data + 36), gid = GetUi32(data + 40);
        if (uid != UINT32_MAX)
            result.item.user = std::to_string(uid);
        if (gid != UINT32_MAX)
            result.item.group = std::to_string(gid);
        UInt32 attributes = GetUi32(data + base - 8), allocation = GetUi32(data + base - 4);
        if (attributes % 4 || attributes > bytes.size() - base || allocation > bytes.size() - base - attributes ||
            base + attributes + allocation > 16u + GetUi16(data + 10))
            return ErrorCode::DataError;
        SizeT start = base + attributes;
        if (flags == 3) {
            if (result.item.size > allocation)
                return ErrorCode::DataError;
            auto offset = physical(at.partition, at.block, at.length);
            if (!offset)
                return offset.error();
            Z7_TRY(addExtent(result, offset.value() + start, result.item.size));
            result.item.packedSize = result.item.size;
        } else {
            std::unordered_set<UInt64> seen;
            Z7_TRY(allocations(result, data + start, allocation, flags, at.partition, 0, seen));
            UInt64 length = 0;
            for (const auto& extent : result.extents) {
                if (extent.length > UINT64_MAX - length)
                    return ErrorCode::DataError;
                length += extent.length;
            }
            if (length < result.item.size)
                return ErrorCode::DataError;
        }
        return result;
    }
    auto directory(Address at, const OpticalFile& dir, const std::string& path, unsigned depth) -> VoidResult {
        UInt64 key = (UInt64(at.partition) << 32) | at.block;
        if (depth > 256 || !_visited.insert(key).second)
            return ErrorCode::DataError;
        auto loaded = bytes(dir, 64u << 20);
        if (!loaded)
            return loaded.error();
        const auto& data = loaded.value();
        SizeT offset = 0;
        std::unordered_set<std::string> names;
        for (; offset < data.size();) {
            if (data.size() - offset < 38)
                return ErrorCode::DataError;
            const Byte* entry = data.data() + offset;
            UInt32 nameSize = entry[19], implementation = GetUi16(entry + 36);
            SizeT size = (38 + implementation + nameSize + 3) & ~SizeT(3);
            if (size > data.size() - offset)
                return ErrorCode::DataError;
            auto location = position(dir, offset);
            if (!location)
                return location.error();
            const auto& part = _partitions.at(_maps[at.partition]);
            UInt32 block = (UInt32)(location.value() / _block - part.start);
            auto checked = tag(entry, size, block);
            if (!checked)
                return checked.error();
            if (checked.value() != 257 || 16u + GetUi16(entry + 10) != size)
                return ErrorCode::DataError;
            offset += size;
            if (entry[18] & (4 | 8))
                continue;
            auto name = dstring(entry + 38 + implementation, nameSize);
            if (!name)
                return name.error();
            if (!names.insert(name.value()).second)
                return ErrorCode::DataError;
            Address child = address(entry + 20);
            auto value = file(child);
            if (!value)
                return value.error();
            bool isDir = (entry[18] & 2) != 0;
            if (value.value().item.isDir != isDir)
                return ErrorCode::DataError;
            std::string full = path.empty() ? name.value() : path + "/" + name.value();
            OpticalFile item = value.value();
            item.item.name = full;
            if (item.item.isDir)
                item.item.size = 0;
            if (_files.size() >= 1000000)
                return ErrorCode::Unsupported;
            _files.push_back(std::move(item));
            if (isDir)
                Z7_TRY(directory(child, value.value(), full, depth + 1));
        }
        return {};
    }
    auto parse() -> VoidResult {
        UInt64 anchor = 0;
        std::vector<Byte> buffer;
        for (UInt32 candidate : {2048u, 512u, 1024u, 4096u}) {
            UInt64 offset = UInt64(candidate) * 256;
            if (offset + candidate > _physical)
                continue;
            Byte header[16];
            Z7_TRY(read(offset, header, 16));
            if (GetUi16(header) != 2 || GetUi32(header + 12) != 256)
                continue;
            _block = candidate;
            buffer.resize(_block);
            Z7_TRY(read(offset, buffer.data(), buffer.size()));
            auto checked = tag(buffer.data(), buffer.size(), 256);
            if (!checked)
                return checked.error();
            anchor = offset;
            break;
        }
        if (!anchor)
            return ErrorCode::NoArchive;
        UInt32 length = GetUi32(buffer.data() + 16), location = GetUi32(buffer.data() + 20);
        if (!length || length % _block || length > (1u << 20))
            return ErrorCode::DataError;
        UInt64 end = UInt64(location) * _block + length;
        if (end > _physical)
            return ErrorCode::UnexpectedEnd;
        std::vector<Byte> logical;
        bool terminated = false;
        for (UInt32 index = 0; index < length / _block; ++index) {
            buffer.resize(_block);
            Z7_TRY(read(UInt64(location + index) * _block, buffer.data(), buffer.size()));
            auto checked = tag(buffer.data(), buffer.size(), location + index);
            if (!checked)
                return checked.error();
            const Byte* data = buffer.data();
            if (checked.value() == 8) {
                terminated = true;
                break;
            }
            if (checked.value() == 5) {
                if (_block < 196)
                    return ErrorCode::DataError;
                UInt16 number = GetUi16(data + 22);
                Partition part{GetUi32(data + 188), GetUi32(data + 192)};
                if (!part.length || (UInt64(part.start) + part.length) * _block > _physical ||
                    !_partitions.emplace(number, part).second)
                    return ErrorCode::DataError;
            }
            if (checked.value() == 6) {
                if (!logical.empty())
                    return ErrorCode::Unsupported;
                logical = buffer;
            }
        }
        if (!terminated || logical.size() < 446 || _partitions.empty())
            return ErrorCode::DataError;
        const Byte* data = logical.data();
        if (GetUi32(data + 212) != _block)
            return ErrorCode::Unsupported;
        UInt32 maps = GetUi32(data + 268), bytes = GetUi32(data + 264);
        if (!maps || maps > 16 || bytes > logical.size() - 440 || 440 + bytes > 16u + GetUi16(data + 10))
            return ErrorCode::DataError;
        SizeT offset = 440;
        for (UInt32 i = 0; i < maps; ++i) {
            if (offset + 6 > 440 + bytes || data[offset + 1] != 6)
                return ErrorCode::Unsupported;
            if (data[offset] != 1 || GetUi16(data + offset + 2) != 1)
                return ErrorCode::Unsupported;
            UInt16 number = GetUi16(data + offset + 4);
            if (!_partitions.count(number))
                return ErrorCode::DataError;
            _maps.push_back(number);
            offset += 6;
        }
        if (offset != 440 + bytes)
            return ErrorCode::DataError;
        Address fsd = address(data + 248);
        auto loaded = descriptor(fsd);
        if (!loaded)
            return loaded.error();
        if (loaded.value().size() < 416 || GetUi16(loaded.value().data()) != 256)
            return ErrorCode::DataError;
        Address root = address(loaded.value().data() + 400);
        auto dir = file(root);
        if (!dir)
            return dir.error();
        if (!dir.value().item.isDir)
            return ErrorCode::DataError;
        return directory(root, dir.value(), "", 0);
    }

  public:
    auto close() -> void override {
        OpticalReader::close();
        _partitions.clear();
        _maps.clear();
        _visited.clear();
        _block = 0;
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(stream)));
        _partitions.clear();
        _maps.clear();
        _visited.clear();
        _block = 0;
        auto result = parse();
        if (!result) {
            close();
            return result.error();
        }
        _opened = true;
        return {};
    }
};
struct Register {
    Register() {
        RegisterReadOnlyHandler("Udf", {"udf", "iso", "img"}, {}, 0, 0, [] { return std::make_unique<UdfReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
