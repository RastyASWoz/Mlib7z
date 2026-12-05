// HFS+ / HFSX: real catalog and overflow B-trees, bounded forks and resource streams.
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../OpticalReader.h"
#include "CpuArch.h"

#include <functional>
#include <map>
#include <set>
#include <tuple>
namespace lib7z::archive {
namespace {
class HfsReader : public OpticalReader {
    struct Extent {
        UInt32 start, count;
    };
    struct Fork {
        UInt64 size = 0;
        UInt32 blocks = 0;
        std::vector<Extent> extents;
    };
    using Key = std::tuple<UInt32, Byte, UInt32>;
    std::map<Key, std::vector<Extent>> _overflow;
    UInt64 _base = 0;
    UInt32 _block = 0, _total = 0;
    auto fork(const Byte* data) -> Result<Fork> {
        Fork value;
        value.size = GetBe64(data);
        value.blocks = GetBe32(data + 12);
        bool ended = false;
        UInt64 count = 0;
        for (unsigned i = 0; i < 8; ++i) {
            UInt32 start = GetBe32(data + 16 + i * 8), blocks = GetBe32(data + 20 + i * 8);
            if (!blocks) {
                if (start)
                    return ErrorCode::DataError;
                ended = true;
                continue;
            }
            if (ended || start > _total || blocks > _total - start)
                return ErrorCode::DataError;
            count += blocks;
            value.extents.push_back({start, blocks});
        }
        if (count > value.blocks || value.blocks > _total || value.size > UInt64(value.blocks) * _block)
            return ErrorCode::DataError;
        return value;
    }
    auto resolve(Fork& value, UInt32 id, Byte type) -> VoidResult {
        UInt64 count = 0;
        for (const auto& e : value.extents)
            count += e.count;
        unsigned rounds = 0;
        while (count < value.blocks) {
            if (++rounds > 1000000)
                return ErrorCode::Unsupported;
            auto entry = _overflow.find(Key{id, type, (UInt32)count});
            if (entry == _overflow.end())
                return ErrorCode::Unsupported;
            UInt64 before = count;
            for (const auto& extent : entry->second) {
                if (extent.start > _total || extent.count > _total - extent.start)
                    return ErrorCode::DataError;
                count += extent.count;
                value.extents.push_back(extent);
            }
            if (count == before || count > value.blocks)
                return ErrorCode::DataError;
        }
        std::vector<std::pair<UInt32, UInt32>> ranges;
        for (const auto& extent : value.extents)
            ranges.emplace_back(extent.start, extent.start + extent.count);
        std::sort(ranges.begin(), ranges.end());
        for (SizeT i = 1; i < ranges.size(); ++i)
            if (ranges[i].first < ranges[i - 1].second)
                return ErrorCode::DataError;
        return {};
    }
    auto file(const Fork& fork) -> Result<OpticalFile> {
        OpticalFile result;
        result.item.size = fork.size;
        result.item.packedSize = UInt64(fork.blocks) * _block;
        UInt64 remaining = fork.size;
        for (const auto& extent : fork.extents) {
            UInt64 size = std::min<UInt64>(UInt64(extent.count) * _block, remaining);
            Z7_TRY(addExtent(result, _base + UInt64(extent.start) * _block, size));
            remaining -= size;
        }
        if (remaining)
            return ErrorCode::UnexpectedEnd;
        return result;
    }
    auto meta(const Fork& fork) -> Result<std::vector<Byte>> {
        if (fork.size > (16u << 20))
            return ErrorCode::Unsupported;
        auto value = file(fork);
        if (!value)
            return value.error();
        return bytes(value.value(), 16u << 20);
    }
    auto tree(const Fork& fork) -> Result<std::vector<std::vector<Byte>>> {
        auto read = meta(fork);
        if (!read)
            return read.error();
        const auto& data = read.value();
        if (data.size() < 512 || data[8] != 1)
            return ErrorCode::DataError;
        UInt32 size = GetBe16(data.data() + 32), total = GetBe32(data.data() + 36), root = GetBe32(data.data() + 16),
               first = GetBe32(data.data() + 24), last = GetBe32(data.data() + 28);
        UInt32 leafRecords = GetBe32(data.data() + 20);
        UInt16 depth = GetBe16(data.data() + 14);
        if (size < 512 || size > 65536 || (size & (size - 1)) || !total || UInt64(total) * size > data.size() ||
            depth > 64)
            return ErrorCode::DataError;
        auto records = [&](UInt32 number) -> Result<std::vector<std::vector<Byte>>> {
            if (number >= total)
                return ErrorCode::DataError;
            const Byte* node = data.data() + UInt64(number) * size;
            UInt32 count = GetBe16(node + 10);
            if (UInt64(count + 1) * 2 > size - 14)
                return ErrorCode::DataError;
            UInt32 limit = size - (count + 1) * 2, previous = 0;
            std::vector<std::vector<Byte>> result;
            for (UInt32 i = 0; i <= count; ++i) {
                UInt32 at = GetBe16(node + size - (i + 1) * 2);
                if (at < 14 || at > limit || (i && at <= previous))
                    return ErrorCode::DataError;
                if (i)
                    result.emplace_back(node + previous, node + at);
                previous = at;
            }
            return result;
        };
        auto header = records(0);
        if (!header || header.value().empty() || header.value()[0].size() < 106)
            return ErrorCode::DataError;
        if (!depth) {
            if (root || first || last || leafRecords)
                return ErrorCode::DataError;
            return std::vector<std::vector<Byte>>{};
        }
        if (!root || root >= total || !first || first >= total || !last || last >= total)
            return ErrorCode::DataError;
        std::set<UInt32> visited;
        std::vector<UInt32> leaves;
        std::function<VoidResult(UInt32, unsigned)> walk = [&](UInt32 number, unsigned level) -> VoidResult {
            if (!number || number >= total || !visited.insert(number).second)
                return ErrorCode::DataError;
            const Byte* node = data.data() + UInt64(number) * size;
            if (node[9] != level)
                return ErrorCode::DataError;
            auto entries = records(number);
            if (!entries)
                return entries.error();
            if (entries.value().empty())
                return ErrorCode::DataError;
            if (level == 1) {
                if (node[8] != 0xFF)
                    return ErrorCode::DataError;
                leaves.push_back(number);
            } else {
                if (node[8] != 0)
                    return ErrorCode::DataError;
                for (const auto& entry : entries.value()) {
                    if (entry.size() < 6 || static_cast<size_t>(GetBe16(entry.data())) + 6 > entry.size())
                        return ErrorCode::DataError;
                    Z7_TRY(walk(GetBe32(entry.data() + entry.size() - 4), level - 1));
                }
            }
            return {};
        };
        Z7_TRY(walk(root, depth));
        std::vector<std::vector<Byte>> result;
        UInt32 current = first, previous = 0;
        SizeT index = 0;
        while (current) {
            if (index >= leaves.size() || leaves[index++] != current)
                return ErrorCode::DataError;
            const Byte* node = data.data() + UInt64(current) * size;
            if (GetBe32(node + 4) != previous)
                return ErrorCode::DataError;
            auto entries = records(current);
            if (!entries)
                return entries.error();
            for (auto& entry : entries.value())
                result.push_back(std::move(entry));
            previous = current;
            current = GetBe32(node);
        }
        if (previous != last || index != leaves.size() || result.size() != leafRecords)
            return ErrorCode::DataError;
        return result;
    }
    static auto text(const Byte* data, UInt32 count) -> Result<std::string> {
        std::vector<UInt16> units(count);
        for (UInt32 i = 0; i < count; ++i)
            units[i] = GetBe16(data + i * 2);
        try {
            auto name = lib7z::text::utf16ToUtf8(units.data(), units.size());
            if (name.empty() || name.find('\0') != std::string::npos || name.find('/') != std::string::npos)
                return ErrorCode::DataError;
            return name;
        } catch (const std::range_error&) { return ErrorCode::DataError; }
    }
    static std::optional<FileTime> stamp(UInt32 value) {
        if (!value)
            return {};
        return lib7z::time::fromNtfs((UInt64(value) + 9561628800ULL) * 10000000ULL);
    }
    auto parse() -> VoidResult {
        Byte header[512];
        Z7_TRY(read(1024, header, 512));
        if (GetBe16(header) == 0x4244) {
            if (GetBe16(header + 124) != 0x482B)
                return ErrorCode::Unsupported;
            UInt32 oldBlock = GetBe32(header + 20);
            if (!oldBlock || (oldBlock & 511))
                return ErrorCode::DataError;
            _base = UInt64(GetBe16(header + 28)) * 512 + UInt64(GetBe16(header + 126)) * oldBlock;
            Z7_TRY(read(_base + 1024, header, 512));
        }
        UInt16 signature = GetBe16(header), version = GetBe16(header + 2);
        if (!((signature == 0x482B && version == 4) || (signature == 0x4858 && version == 5)))
            return ErrorCode::NoArchive;
        _block = GetBe32(header + 40);
        _total = GetBe32(header + 44);
        if (_block < 512 || _block > (1u << 20) || (_block & (_block - 1)) || !_total || _base > _physical ||
            UInt64(_block) * _total > _physical - _base)
            return ErrorCode::DataError;
        if (GetBe32(header + 48) > _total)
            return ErrorCode::DataError;
        _limit = _base + UInt64(_block) * _total;
        auto extents = fork(header + 192);
        if (!extents)
            return extents.error();
        Z7_TRY(resolve(extents.value(), 3, 0));
        auto overflow = tree(extents.value());
        if (!overflow)
            return overflow.error();
        for (const auto& entry : overflow.value()) {
            if (entry.size() != 76 || GetBe16(entry.data()) != 10 || entry[3] || (entry[2] != 0 && entry[2] != 0xFF))
                return ErrorCode::DataError;
            Key key{GetBe32(entry.data() + 4), entry[2], GetBe32(entry.data() + 8)};
            std::vector<Extent> list;
            bool ended = false;
            for (unsigned i = 0; i < 8; ++i) {
                UInt32 start = GetBe32(entry.data() + 12 + i * 8), count = GetBe32(entry.data() + 16 + i * 8);
                if (!count) {
                    if (start)
                        return ErrorCode::DataError;
                    ended = true;
                    continue;
                }
                if (ended)
                    return ErrorCode::DataError;
                list.push_back({start, count});
            }
            if (list.empty() || !_overflow.emplace(key, std::move(list)).second)
                return ErrorCode::DataError;
        }
        auto catalog = fork(header + 272);
        if (!catalog)
            return catalog.error();
        Z7_TRY(resolve(catalog.value(), 4, 0));
        auto entries = tree(catalog.value());
        if (!entries)
            return entries.error();
        struct Item {
            UInt32 parent;
            std::string name, path;
            bool directory;
            ArchiveItem item;
            Fork data, resource;
        };
        std::map<UInt32, Item> items;
        UInt32 files = 0, folders = 0;
        for (const auto& entry : entries.value()) {
            if (entry.size() < 10)
                return ErrorCode::DataError;
            UInt32 key = GetBe16(entry.data()), parent = GetBe32(entry.data() + 2), length = GetBe16(entry.data() + 6);
            if (length > 255 || key != 6 + length * 2 || key + 4 > entry.size())
                return ErrorCode::DataError;
            UInt32 at = key + 2;
            UInt16 type = GetBe16(entry.data() + at);
            if (type == 3 || type == 4) {
                if (entry.size() < at + 10 || GetBe16(entry.data() + at + 8) * 2 + at + 10 != entry.size())
                    return ErrorCode::DataError;
                continue;
            }
            if (type != 1 && type != 2)
                return ErrorCode::Unsupported;
            if (entry.size() != at + (type == 1 ? 88 : 248))
                return ErrorCode::DataError;
            auto name = text(entry.data() + 8, length);
            if (!name)
                return name.error();
            const Byte* record = entry.data() + at;
            UInt32 id = GetBe32(record + 8);
            if (id < 2 || items.count(id))
                return ErrorCode::DataError;
            if (record[41] & 0x20)
                return ErrorCode::Unsupported;
            Item item;
            item.parent = parent;
            item.name = std::move(name.value());
            item.directory = type == 1;
            item.item.isDir = item.directory;
            item.item.inode = id;
            item.item.posixAttrib = GetBe16(record + 42);
            item.item.user = std::to_string(GetBe32(record + 32));
            item.item.group = std::to_string(GetBe32(record + 36));
            item.item.cTime = stamp(GetBe32(record + 12));
            item.item.mTime = stamp(GetBe32(record + 16));
            item.item.aTime = stamp(GetBe32(record + 24));
            if (type == 2) {
                auto data = fork(record + 88), resource = fork(record + 168);
                if (!data)
                    return data.error();
                if (!resource)
                    return resource.error();
                item.data = std::move(data.value());
                item.resource = std::move(resource.value());
                Z7_TRY(resolve(item.data, id, 0));
                Z7_TRY(resolve(item.resource, id, 0xFF));
                ++files;
            } else
                ++folders;
            items.emplace(id, std::move(item));
        }
        if (!items.count(2) || !items[2].directory || items[2].parent != 1 || files != GetBe32(header + 32) ||
            folders != GetBe32(header + 36) + 1)
            return ErrorCode::DataError;
        std::set<UInt32> active;
        std::set<std::string> paths;
        UInt64 names = 0;
        std::function<VoidResult(UInt32, unsigned)> path = [&](UInt32 id, unsigned depth) -> VoidResult {
            auto found = items.find(id);
            if (found == items.end() || depth > 256)
                return ErrorCode::DataError;
            auto& item = found->second;
            if (!item.path.empty())
                return {};
            if (!active.insert(id).second)
                return ErrorCode::DataError;
            if (id == 2)
                item.path = item.name;
            else {
                auto parent = items.find(item.parent);
                if (parent == items.end() || !parent->second.directory)
                    return ErrorCode::DataError;
                Z7_TRY(path(item.parent, depth + 1));
                item.path = parent->second.path + "/" + item.name;
            }
            if (item.path.size() > (16u << 20) - names || !paths.insert(item.path).second)
                return ErrorCode::DataError;
            names += item.path.size();
            active.erase(id);
            return {};
        };
        for (auto& pair : items) {
            Z7_TRY(path(pair.first, 0));
            auto& item = pair.second;
            OpticalFile output;
            if (!item.directory) {
                auto data = file(item.data);
                if (!data)
                    return data.error();
                output = std::move(data.value());
            }
            ArchiveItem metadata = item.item;
            metadata.name = item.path;
            metadata.size = output.item.size;
            metadata.packedSize = output.item.packedSize;
            output.item = metadata;
            _files.push_back(std::move(output));
            if (item.resource.size) {
                auto resource = file(item.resource);
                if (!resource)
                    return resource.error();
                auto stream = std::move(resource.value());
                metadata.name += ":rsrc";
                metadata.isAltStream = true;
                metadata.size = stream.item.size;
                metadata.packedSize = stream.item.packedSize;
                stream.item = metadata;
                _files.push_back(std::move(stream));
            }
        }
        _opened = true;
        return {};
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> input, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(input)));
        auto result = parse();
        if (!result)
            close();
        return result;
    }
    auto close() -> void override {
        OpticalReader::close();
        _overflow.clear();
        _base = 0;
        _block = _total = 0;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback))
            return ErrorCode::InvalidArg;
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_files.size();
        for (UInt32 i = 0; i < count; ++i)
            if (!all && indices[i] >= _files.size())
                return ErrorCode::InvalidArg;
        if (callback && count && !callback->onProgress(nullptr, nullptr))
            return ErrorCode::ProgressAbort;
        Byte bytes[65536];
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            const auto& file = _files[index];
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode)
                Z7_TRY(callback->getStream(index, &output, 0));
            UInt64 offset = 0;
            while (offset < file.item.size) {
                SizeT size = (SizeT)std::min<UInt64>(sizeof(bytes), file.item.size - offset);
                Z7_TRY(content(file, offset, bytes, size));
                if (output)
                    Z7_TRY(output->writeExact(bytes, size));
                offset += size;
                if (callback && !callback->onProgress(&offset, &offset))
                    return ErrorCode::ProgressAbort;
            }
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct Register {
    Register() {
        RegisterReadOnlyHandler("HFS", {"hfs", "hfsx"}, {'H', '+', 0, 4}, 1024, 0,
                                [] { return std::make_unique<HfsReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
