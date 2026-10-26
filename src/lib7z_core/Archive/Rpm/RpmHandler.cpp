#include "RpmFormat.h"
namespace lib7z::archive {
namespace {
class RpmReader : public unixarc::Reader {
    rpmfmt::Header _signature, _header;
    UInt64 _payload = 0;
    std::string _compressor;
    auto header(UInt64 offset) -> Result<rpmfmt::Header> {
        Byte prefix[16];
        Z7_TRY(read(offset, prefix, 16));
        UInt32 count = GetBe32(prefix + 8), size = GetBe32(prefix + 12);
        UInt64 total = 16 + UInt64(count) * 16 + size;
        if (count > 1000000 || total > (64u << 20))
            return ErrorCode::Unsupported;
        rpmfmt::Header result;
        result.bytes.resize((SizeT)total);
        Z7_TRY(read(offset, result.bytes.data(), result.bytes.size()));
        Z7_TRY(result.parse());
        return result;
    }
    auto hashString(rpmfmt::Header& header, UInt32 tag, const std::string& algorithm, const Byte* data, SizeT size)
        -> VoidResult {
        auto entry = header.entries.find(tag);
        if (entry == header.entries.end())
            return {};
        if (entry->second.count != 1 || (entry->second.type != 6 && entry->second.type != 8))
            return ErrorCode::DataError;
        auto expected = header.string(tag);
        if (expected.empty())
            return ErrorCode::DataError;
        auto digest = rpmfmt::digest(algorithm, data, size);
        if (!digest)
            return digest.error();
        if (rpmfmt::hex(digest.value()) != expected)
            return ErrorCode::CRCError;
        return {};
    }
    auto parse() -> VoidResult {
        Byte lead[96];
        Z7_TRY(read(0, lead, 96));
        if (GetBe32(lead) != 0xEDABEEDB)
            return ErrorCode::NoArchive;
        if (lead[4] < 3 || lead[4] > 4 || GetBe16(lead + 6) > 1)
            return ErrorCode::Unsupported;
        UInt16 type = GetBe16(lead + 78);
        UInt64 offset = 96;
        if (type == 5) {
            auto signature = header(offset);
            if (!signature)
                return signature.error();
            _signature = std::move(signature.value());
            offset = (offset + _signature.bytes.size() + 7) & ~UInt64(7);
        } else if (type == 1)
            offset += 256;
        else if (type != 0)
            return ErrorCode::Unsupported;
        auto main = header(offset);
        if (!main)
            return main.error();
        _header = std::move(main.value());
        _payload = offset + _header.bytes.size();
        if (_payload >= _size || _size - _payload > (256u << 20))
            return ErrorCode::DataError;
        if (auto size = _signature.integer(1000))
            if (*size != _size - offset)
                return ErrorCode::DataError;
        Z7_TRY(hashString(_signature, 269, "SHA1", _header.bytes.data(), _header.bytes.size()));
        Z7_TRY(hashString(_signature, 273, "SHA256", _header.bytes.data(), _header.bytes.size()));
        _compressor = _header.string(1125);
        std::string format = _header.string(1124);
        if (!format.empty() && format != "cpio")
            return ErrorCode::Unsupported;
        if (_compressor.empty()) {
            Byte magic[6];
            Z7_TRY(read(_payload, magic, 6));
            if (magic[0] == 0x1F && magic[1] == 0x8B)
                _compressor = "gzip";
            else if (magic[0] == 'B' && magic[1] == 'Z')
                _compressor = "bzip2";
            else if (magic[0] == 0xFD && magic[1] == '7')
                _compressor = "xz";
            else if (GetUi32(magic) == 0xFD2FB528)
                _compressor = "zstd";
            else if (!std::memcmp(magic, "07070", 5))
                _compressor = "none";
            else
                return ErrorCode::Unsupported;
        }
        std::string extension = _compressor == "gzip"    ? "gz"
                                : _compressor == "bzip2" ? "bz2"
                                : _compressor == "zstd"  ? "zst"
                                : _compressor == "xz"    ? "xz"
                                : _compressor == "none"  ? ""
                                                         : std::string();
        if (extension.empty() && _compressor != "none")
            return ErrorCode::Unsupported;
        std::string name = _header.string(1000), version = _header.string(1001), release = _header.string(1002),
                    arch = _header.string(1022);
        if (name.empty()) {
            SizeT length = 0;
            while (length < 66 && lead[10 + length])
                ++length;
            name.assign(reinterpret_cast<const char*>(lead + 10), length);
        }
        if (!version.empty())
            name += "-" + version;
        if (!release.empty())
            name += "-" + release;
        name += "." +
                (GetBe16(lead + 6) == 1 ? std::string("src")
                 : arch.empty()         ? std::string("noarch")
                                        : arch) +
                ".cpio";
        if (!extension.empty())
            name += "." + extension;
        if (name.find_first_of("/\\") != std::string::npos)
            return ErrorCode::DataError;
        unixarc::Member member;
        member.offset = _payload;
        member.item.name = name;
        member.item.size = member.item.packedSize = _size - _payload;
        if (auto stamp = _header.integer(1006))
            member.item.mTime = time::fromNtfs((*stamp + time::kUnixEpochSeconds) * time::kTicksPerSecond);
        _members.push_back(std::move(member));
        return {};
    }
    auto verify() -> VoidResult {
        std::vector<Byte> payload((SizeT)(_size - _payload));
        Z7_TRY(read(_payload, payload.data(), payload.size()));
        auto md5 = _signature.entries.find(1004);
        if (md5 != _signature.entries.end()) {
            if (md5->second.type != 7 || md5->second.count != 16)
                return ErrorCode::DataError;
            auto digest =
                rpmfmt::digest("MD5", _header.bytes.data(), _header.bytes.size(), payload.data(), payload.size());
            if (!digest)
                return digest.error();
            if (std::memcmp(digest.value().data(), _signature.bytes.data() + _signature.store + md5->second.offset, 16))
                return ErrorCode::CRCError;
        }
        auto algorithm = _header.integer(5093);
        std::string method = !algorithm || *algorithm == 8 ? "SHA256"
                             : *algorithm == 1             ? "MD5"
                             : *algorithm == 2             ? "SHA1"
                                                           : "";
        if (method.empty())
            return ErrorCode::Unsupported;
        Z7_TRY(hashString(_header, 5092, method, payload.data(), payload.size()));
        std::vector<Byte> cpio;
        if (_compressor == "none")
            cpio = std::move(payload);
        else {
            std::string format = _compressor == "gzip"    ? "GZip"
                                 : _compressor == "bzip2" ? "BZip2"
                                 : _compressor == "xz"    ? "XZ"
                                                          : "Zstd";
            auto decoder = core::ArchiveRegistry::instance().createReader(format);
            if (!decoder)
                return ErrorCode::Unsupported;
            Z7_TRY(decoder->open(std::make_unique<io::MemoryReader>(payload)));
            rpmfmt::Capture capture;
            Z7_TRY(decoder->extract(nullptr, UINT32_MAX, 0, &capture));
            cpio = std::move(capture.bytes);
        }
        if (auto size = _signature.integer(1007))
            if (*size != cpio.size())
                return ErrorCode::DataError;
        Z7_TRY(hashString(_header, 5097, method, cpio.data(), cpio.size()));
        auto reader = core::ArchiveRegistry::instance().createReader("Cpio");
        if (!reader)
            return ErrorCode::Unsupported;
        Z7_TRY(reader->open(std::make_unique<io::MemoryReader>(cpio)));
        return reader->extract(nullptr, UINT32_MAX, 1, nullptr);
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
    auto close() -> void override {
        unixarc::Reader::close();
        _header = {};
        _signature = {};
        _compressor.clear();
        _payload = 0;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback))
            return ErrorCode::InvalidArg;
        if (!count)
            return {};
        if (count != UINT32_MAX && (count != 1 || indices[0]))
            return ErrorCode::InvalidArg;
        Z7_TRY(verify());
        return unixarc::Reader::extract(indices, count, testMode, callback);
    }
};
struct Register {
    Register() {
        RegisterReadOnlyHandler("Rpm", {"rpm"}, {0xED, 0xAB, 0xEE, 0xDB}, 0, 0,
                                [] { return std::make_unique<RpmReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
