// Common bounded Unix archive I/O, numeric fields and newc output.
#ifndef LIB7Z_UNIX_ARCHIVE_H
#define LIB7Z_UNIX_ARCHIVE_H
#include "lib7z/io/MemoryStream.h"
#include "lib7z/time/FileTime.h"

#include "HandlerUtil.h"

#include <algorithm>
#include <cstdio>
#include <map>
namespace lib7z::archive::unixarc {
inline auto number(const Byte* data, SizeT width, unsigned base, bool blank = false) -> Result<UInt64> {
    UInt64 value = 0;
    SizeT offset = 0;
    while (offset < width && data[offset] == ' ')
        ++offset;
    bool present = false;
    for (; offset < width && data[offset] != ' '; ++offset) {
        unsigned c = data[offset];
        unsigned digit = c >= '0' && c <= '9'   ? c - '0'
                         : c >= 'a' && c <= 'f' ? c - 'a' + 10
                         : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                                : base;
        if (digit >= base || value > (UINT64_MAX - digit) / base)
            return ErrorCode::DataError;
        value = value * base + digit;
        present = true;
    }
    for (; offset < width; ++offset)
        if (data[offset] != ' ')
            return ErrorCode::DataError;
    if (!present && !blank)
        return ErrorCode::DataError;
    return value;
}
struct Member {
    ArchiveItem item;
    UInt64 offset = 0;
    bool checksum = false;
    UInt32 sum = 0;
};
class Reader : public ArchiveReader {
  protected:
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _size = 0;
    bool _opened = false;
    std::vector<Member> _members;
    auto read(UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > _size || size > _size - offset)
            return ErrorCode::UnexpectedEnd;
        SizeT done = 0;
        while (done < size) {
            auto value = _stream->readAt(offset + done, bytes + done, size - done);
            if (!value)
                return value.error();
            if (!value.value() || value.value() > size - done)
                return ErrorCode::UnexpectedEnd;
            done += value.value();
        }
        return {};
    }
    auto start(std::unique_ptr<io::RandomAccessReader> stream) -> VoidResult {
        close();
        if (!stream)
            return ErrorCode::InvalidArg;
        _stream = std::move(stream);
        auto size = _stream->size();
        if (!size) {
            close();
            return size.error();
        }
        _size = size.value();
        if (_size > INT64_MAX) {
            close();
            return ErrorCode::Unsupported;
        }
        return {};
    }

  public:
    auto close() -> void override {
        _stream.reset();
        _members.clear();
        _size = 0;
        _opened = false;
    }
    auto numItems() const -> UInt32 override { return (UInt32)_members.size(); }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (!_opened || index >= _members.size())
            return ErrorCode::InvalidArg;
        return _members[index].item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback))
            return ErrorCode::InvalidArg;
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_members.size();
        Byte bytes[65536];
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            if (index >= _members.size())
                return ErrorCode::InvalidArg;
            const auto& member = _members[index];
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode)
                Z7_TRY(callback->getStream(index, &output, 0));
            UInt64 offset = 0;
            UInt32 sum = 0;
            if (!member.item.isDir)
                while (offset < member.item.size) {
                    SizeT size = (SizeT)std::min<UInt64>(sizeof(bytes), member.item.size - offset);
                    Z7_TRY(read(member.offset + offset, bytes, size));
                    if (member.checksum)
                        for (SizeT j = 0; j < size; ++j)
                            sum += bytes[j];
                    if (output)
                        Z7_TRY(output->writeExact(bytes, size));
                    offset += size;
                }
            if (member.checksum && sum != member.sum)
                return ErrorCode::CRCError;
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct Input {
    std::string name;
    std::vector<Byte> bytes;
    bool dir = false;
    UInt64 mtime = 0;
};
inline auto collect(UInt32 count, IArchiveUpdateCallback* callback, bool directories) -> Result<std::vector<Input>> {
    if (count && !callback)
        return ErrorCode::InvalidArg;
    if (count > 1000000)
        return ErrorCode::Unsupported;
    std::vector<Input> result;
    std::map<std::string, bool> types;
    std::map<std::string, bool> explicitNames;
    UInt64 total = 0, namesBytes = 0, pathBytes = 0;
    for (UInt32 i = 0; i < count; ++i) {
        Int32 nd = 1, np = 1;
        UInt32 old = 0;
        Z7_TRY(callback->getUpdateItemInfo(i, &nd, &np, &old));
        if (!nd)
            return ErrorCode::Unsupported;
        Input value;
        Z7_TRY(callback->getArchiveName(i, &value.name));
        std::replace(value.name.begin(), value.name.end(), '\\', '/');
        while (value.name.compare(0, 2, "./") == 0)
            value.name.erase(0, 2);
        while (!value.name.empty() && value.name.back() == '/')
            value.name.pop_back();
        if (value.name.empty() || value.name.front() == '/' || value.name.find('\0') != std::string::npos ||
            value.name.size() > 4096)
            return ErrorCode::InvalidArg;
        if (value.name.size() > (16u << 20) - namesBytes)
            return ErrorCode::Unsupported;
        namesBytes += value.name.size();
        std::unique_ptr<io::SequentialReader> input;
        Z7_TRY(callback->getStream(i, &input));
        value.dir = !input;
        if (!directories &&
            (value.dir || value.name.find('/') != std::string::npos || value.name.find('\n') != std::string::npos))
            return ErrorCode::Unsupported;
        SizeT start = 0;
        unsigned depth = 0;
        for (;;) {
            if (++depth > 256)
                return ErrorCode::Unsupported;
            auto slash = value.name.find('/', start);
            auto part = value.name.substr(start, slash == std::string::npos ? slash : slash - start);
            if (part.empty() || part == "." || part == "..")
                return ErrorCode::InvalidArg;
            if (slash == std::string::npos)
                break;
            auto prefix = value.name.substr(0, slash);
            auto previous = types.find(prefix);
            if (previous != types.end() && !previous->second)
                return ErrorCode::InvalidArg;
            if (previous == types.end()) {
                if (prefix.size() > (16u << 20) - pathBytes)
                    return ErrorCode::Unsupported;
                pathBytes += prefix.size();
            }
            types[prefix] = true;
            start = slash + 1;
        }
        auto previous = types.find(value.name);
        if ((previous != types.end() && previous->second != value.dir) || explicitNames.count(value.name))
            return ErrorCode::InvalidArg;
        if (previous == types.end()) {
            if (value.name.size() > (16u << 20) - pathBytes)
                return ErrorCode::Unsupported;
            pathBytes += value.name.size();
        }
        types[value.name] = value.dir;
        explicitNames[value.name] = true;
        FileTime time{};
        auto stamp = callback->getArchiveMTime(i, &time);
        if (stamp) {
            auto ticks = lib7z::time::toNtfs(time);
            if (!ticks || *ticks < UInt64(lib7z::time::kUnixEpochSeconds) * lib7z::time::kTicksPerSecond)
                return ErrorCode::InvalidArg;
            value.mtime = *ticks / lib7z::time::kTicksPerSecond - lib7z::time::kUnixEpochSeconds;
        } else if (stamp.error() != ErrorCode::NotImplemented)
            return stamp.error();
        if (input) {
            Byte buffer[65536];
            for (;;) {
                auto valueRead = input->read(buffer, sizeof(buffer));
                if (!valueRead)
                    return valueRead.error();
                if (!valueRead.value())
                    break;
                if (valueRead.value() > sizeof(buffer) || valueRead.value() > (256u << 20) - total)
                    return ErrorCode::Unsupported;
                value.bytes.insert(value.bytes.end(), buffer, buffer + valueRead.value());
                total += valueRead.value();
            }
        }
        result.push_back(std::move(value));
        Z7_TRY(callback->setOperationResult(0));
    }
    return result;
}
inline void hex8(Byte* data, UInt32 value) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 7; i >= 0; --i) {
        data[i] = digits[value & 15];
        value >>= 4;
    }
}
inline auto newc(io::SequentialWriter& out, const std::vector<Input>& inputs) -> VoidResult {
    Byte zero[512]{};
    UInt64 position = 0;
    UInt32 inode = 1;
    auto member = [&](const std::string& name, const std::vector<Byte>& bytes, UInt32 mode, UInt32 time) -> VoidResult {
        if (bytes.size() > UINT32_MAX || name.size() >= UINT32_MAX)
            return ErrorCode::Unsupported;
        Byte header[110];
        std::memcpy(header, "070701", 6);
        for (unsigned field = 0; field < 13; ++field)
            hex8(header + 6 + field * 8, 0);
        hex8(header + 6, inode++);
        hex8(header + 14, mode);
        hex8(header + 38, 1);
        hex8(header + 46, time);
        hex8(header + 54, (UInt32)bytes.size());
        hex8(header + 94, (UInt32)name.size() + 1);
        Z7_TRY(out.writeExact(header, 110));
        Z7_TRY(out.writeExact(reinterpret_cast<const Byte*>(name.c_str()), name.size() + 1));
        SizeT padding = (4 - (110 + name.size() + 1) % 4) % 4;
        if (padding)
            Z7_TRY(out.writeExact(zero, padding));
        Z7_TRY(out.writeExact(bytes.data(), bytes.size()));
        SizeT dataPad = (4 - bytes.size() % 4) % 4;
        if (dataPad)
            Z7_TRY(out.writeExact(zero, dataPad));
        position += 110 + name.size() + 1 + padding + bytes.size() + dataPad;
        return {};
    };
    for (const auto& input : inputs) {
        if (input.mtime > UINT32_MAX)
            return ErrorCode::Unsupported;
        Z7_TRY(member(input.name, input.bytes, input.dir ? 040755 : 0100644, (UInt32)input.mtime));
    }
    Z7_TRY(member("TRAILER!!!", {}, 0, 0));
    SizeT padding = (SizeT)((512 - position % 512) % 512);
    if (padding)
        Z7_TRY(out.writeExact(zero, padding));
    return {};
}
} // namespace lib7z::archive::unixarc
#endif
