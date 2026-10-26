#include "../UnixArchive.h"
#include "CpuArch.h"

#include <tuple>
namespace lib7z::archive {
namespace {
class CpioReader : public unixarc::Reader {
    auto parse() -> VoidResult {
        UInt64 offset = 0;
        int dialect = -1;
        bool trailer = false;
        std::map<std::tuple<UInt64, UInt64, UInt64>, std::vector<SizeT>> links;
        while (offset < _size) {
            Byte magic[6];
            Z7_TRY(read(offset, magic, 6));
            int type = !std::memcmp(magic, "070701", 6)   ? 0
                       : !std::memcmp(magic, "070702", 6) ? 1
                       : !std::memcmp(magic, "070707", 6) ? 2
                       : GetUi16(magic) == 070707         ? 3
                       : GetBe16(magic) == 070707         ? 4
                                                          : -1;
            if (type < 0 || (dialect >= 0 && dialect != type))
                return ErrorCode::NoArchive;
            dialect = type;
            UInt64 inode = 0, mode = 0, uid = 0, gid = 0, nlink = 0, mtime = 0, size = 0, nameSize = 0, dev1 = 0,
                   dev2 = 0, check = 0;
            SizeT headerSize = type <= 1 ? 110 : type == 2 ? 76 : 26, alignment = type <= 1 ? 4 : type == 2 ? 1 : 2;
            std::vector<Byte> header(headerSize);
            Z7_TRY(read(offset, header.data(), header.size()));
            if (type <= 1) {
                UInt64 fields[13];
                for (unsigned i = 0; i < 13; ++i) {
                    auto number = unixarc::number(header.data() + 6 + i * 8, 8, 16);
                    if (!number)
                        return number.error();
                    fields[i] = number.value();
                }
                inode = fields[0];
                mode = fields[1];
                uid = fields[2];
                gid = fields[3];
                nlink = fields[4];
                mtime = fields[5];
                size = fields[6];
                dev1 = fields[7];
                dev2 = fields[8];
                nameSize = fields[11];
                check = fields[12];
            } else if (type == 2) {
                UInt64 fields[7];
                for (unsigned i = 0; i < 7; ++i) {
                    auto number = unixarc::number(header.data() + 6 + i * 6, 6, 8);
                    if (!number)
                        return number.error();
                    fields[i] = number.value();
                }
                dev1 = fields[0];
                inode = fields[1];
                mode = fields[2];
                uid = fields[3];
                gid = fields[4];
                nlink = fields[5];
                auto t = unixarc::number(header.data() + 48, 11, 8), n = unixarc::number(header.data() + 59, 6, 8),
                     s = unixarc::number(header.data() + 65, 11, 8);
                if (!t || !n || !s)
                    return ErrorCode::DataError;
                mtime = t.value();
                nameSize = n.value();
                size = s.value();
            } else {
                auto word = [&](SizeT position) -> UInt16 {
                    return type == 3 ? GetUi16(header.data() + position) : GetBe16(header.data() + position);
                };
                dev1 = word(2);
                inode = word(4);
                mode = word(6);
                uid = word(8);
                gid = word(10);
                nlink = word(12);
                mtime = (UInt64(word(16)) << 16) | word(18);
                nameSize = word(20);
                size = (UInt64(word(22)) << 16) | word(24);
            }
            if (!nameSize || nameSize > 4096 || nameSize > _size - offset - headerSize)
                return ErrorCode::DataError;
            std::vector<Byte> name((SizeT)nameSize);
            Z7_TRY(read(offset + headerSize, name.data(), name.size()));
            if (name.back() || std::find(name.begin(), name.end() - 1, Byte(0)) != name.end() - 1)
                return ErrorCode::DataError;
            std::string path(reinterpret_cast<const char*>(name.data()), name.size() - 1);
            UInt64 data = (offset + headerSize + nameSize + alignment - 1) & ~UInt64(alignment - 1);
            if (data > _size || size > _size - data)
                return ErrorCode::UnexpectedEnd;
            UInt64 next = (data + size + alignment - 1) & ~UInt64(alignment - 1);
            if (next > _size)
                return ErrorCode::UnexpectedEnd;
            if (type == 1 && !size && check)
                return ErrorCode::CRCError;
            if (path == "TRAILER!!!") {
                if (size)
                    return ErrorCode::DataError;
                offset = next;
                trailer = true;
                break;
            }
            while (path.compare(0, 2, "./") == 0)
                path.erase(0, 2);
            UInt32 fileType = (UInt32)mode & 0170000;
            bool directory = fileType == 0040000;
            if ((directory && size) || (!directory && fileType != 0100000 && fileType != 0120000))
                return ErrorCode::Unsupported;
            if (path == "." && directory) {
                offset = next;
                continue;
            }
            if (path.empty())
                return ErrorCode::DataError;
            unixarc::Member member;
            member.offset = data;
            member.item.name = path;
            member.item.size = member.item.packedSize = size;
            member.item.isDir = directory;
            member.item.posixAttrib = (UInt32)mode;
            member.item.inode = inode;
            member.item.user = std::to_string(uid);
            member.item.group = std::to_string(gid);
            if (mtime)
                member.item.mTime = time::fromNtfs((mtime + time::kUnixEpochSeconds) * time::kTicksPerSecond);
            member.checksum = type == 1;
            member.sum = (UInt32)check;
            if (fileType == 0120000) {
                if (size > 4096)
                    return ErrorCode::Unsupported;
                std::vector<Byte> target((SizeT)size);
                Z7_TRY(read(data, target.data(), target.size()));
                member.item.symLink.assign(reinterpret_cast<const char*>(target.data()), target.size());
            }
            if (nlink > 1 && fileType == 0100000)
                links[{dev1, dev2, inode}].push_back(_members.size());
            _members.push_back(std::move(member));
            if (_members.size() > 1000000)
                return ErrorCode::Unsupported;
            offset = next;
        }
        if (!trailer)
            return ErrorCode::UnexpectedEnd;
        Byte buffer[4096];
        while (offset < _size) {
            SizeT size = (SizeT)std::min<UInt64>(sizeof(buffer), _size - offset);
            Z7_TRY(read(offset, buffer, size));
            if (!std::all_of(buffer, buffer + size, [](Byte b) { return !b; }))
                return ErrorCode::DataError;
            offset += size;
        }
        for (const auto& group : links) {
            SizeT main = group.second[0];
            for (SizeT index : group.second)
                if (_members[index].item.size) {
                    main = index;
                    break;
                }
            for (SizeT index : group.second) {
                auto& member = _members[index];
                const auto& source = _members[main];
                if (index == main || member.item.size)
                    continue;
                member.offset = source.offset;
                member.item.size = source.item.size;
                member.checksum = source.checksum;
                member.sum = source.sum;
                member.item.hardLink = source.item.name;
            }
        }
        return {};
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(stream)));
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
        RegisterReadOnlyHandler("Cpio", {"cpio"}, {'0', '7', '0', '7', '0'}, 0, 0,
                                [] { return std::make_unique<CpioReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
void __cpio_handler_anchor() {}
