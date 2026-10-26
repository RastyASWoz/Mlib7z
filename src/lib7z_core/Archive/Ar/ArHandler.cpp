#include "../UnixArchive.h"
namespace lib7z::archive {
namespace {
class ArReader : public unixarc::Reader {
    auto parse() -> VoidResult {
        Byte signature[8];
        Z7_TRY(read(0, signature, 8));
        if (std::memcmp(signature, "!<arch>\n", 8))
            return ErrorCode::NoArchive;
        UInt64 offset = 8;
        std::vector<Byte> names;
        std::vector<std::pair<SizeT, UInt64>> references;
        while (offset < _size) {
            Byte header[60];
            Z7_TRY(read(offset, header, 60));
            if (header[58] != '`' || header[59] != '\n')
                return ErrorCode::DataError;
            auto size = unixarc::number(header + 48, 10, 10);
            auto mtime = unixarc::number(header + 16, 12, 10, true), uid = unixarc::number(header + 28, 6, 10, true),
                 gid = unixarc::number(header + 34, 6, 10, true), mode = unixarc::number(header + 40, 8, 8, true);
            if (!size || !mtime || !uid || !gid || !mode)
                return ErrorCode::DataError;
            UInt64 body = offset + 60;
            if (size.value() > _size - body)
                return ErrorCode::UnexpectedEnd;
            std::string name(reinterpret_cast<const char*>(header), 16);
            while (!name.empty() && name.back() == ' ')
                name.pop_back();
            UInt64 dataOffset = body, dataSize = size.value();
            if (name == "//") {
                if (size.value() > (16u << 20) || !names.empty())
                    return ErrorCode::Unsupported;
                names.resize((SizeT)size.value());
                Z7_TRY(read(body, names.data(), names.size()));
            } else if (name != "/" && name != "/SYM64/" && name != "__.SYMDEF" && name != "__.SYMDEF SORTED") {
                bool reference = name.size() > 1 && name[0] == '/';
                UInt64 nameReference = 0;
                if (name.compare(0, 3, "#1/") == 0) {
                    auto length = unixarc::number(reinterpret_cast<const Byte*>(name.data() + 3), name.size() - 3, 10);
                    if (!length || !length.value() || length.value() > 4096 || length.value() > dataSize)
                        return ErrorCode::DataError;
                    std::vector<Byte> text((SizeT)length.value());
                    Z7_TRY(read(body, text.data(), text.size()));
                    auto zero = std::find(text.begin(), text.end(), Byte(0));
                    if (!std::all_of(zero, text.end(), [](Byte b) { return !b; }))
                        return ErrorCode::DataError;
                    name.assign(reinterpret_cast<const char*>(text.data()), (SizeT)(zero - text.begin()));
                    dataOffset += length.value();
                    dataSize -= length.value();
                    reference = false;
                } else if (reference) {
                    auto number = unixarc::number(reinterpret_cast<const Byte*>(name.data() + 1), name.size() - 1, 10);
                    if (!number)
                        return number.error();
                    nameReference = number.value();
                } else if (!name.empty() && name.back() == '/')
                    name.pop_back();
                if (name.empty() || name.find('\0') != std::string::npos)
                    return ErrorCode::DataError;
                unixarc::Member member;
                member.item.name = name;
                member.item.size = member.item.packedSize = dataSize;
                member.offset = dataOffset;
                member.item.posixAttrib = (UInt32)mode.value();
                member.item.user = std::to_string(uid.value());
                member.item.group = std::to_string(gid.value());
                if (mtime.value())
                    member.item.mTime =
                        time::fromNtfs((mtime.value() + time::kUnixEpochSeconds) * time::kTicksPerSecond);
                if (reference)
                    references.emplace_back(_members.size(), nameReference);
                _members.push_back(std::move(member));
                if (_members.size() > 1000000)
                    return ErrorCode::Unsupported;
            }
            offset = body + size.value();
            if (offset & 1) {
                Byte pad;
                Z7_TRY(read(offset, &pad, 1));
                if (pad != '\n' && pad)
                    return ErrorCode::DataError;
                ++offset;
            }
        }
        for (const auto& reference : references) {
            if (reference.second >= names.size())
                return ErrorCode::DataError;
            SizeT start = (SizeT)reference.second, end = start;
            while (end < names.size() && names[end] && names[end] != '\n')
                ++end;
            if (end == names.size())
                return ErrorCode::DataError;
            if (end > start && names[end - 1] == '/')
                --end;
            if (end == start)
                return ErrorCode::DataError;
            _members[reference.first].item.name.assign(reinterpret_cast<const char*>(names.data() + start),
                                                       end - start);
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
        RegisterReadOnlyHandler("Ar", {"ar", "a", "deb", "udeb", "lib"}, {'!', '<', 'a', 'r', 'c', 'h', '>', '\n'}, 0,
                                0, [] { return std::make_unique<ArReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
void __ar_handler_anchor() {}
