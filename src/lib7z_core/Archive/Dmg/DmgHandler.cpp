// UDIF v4 plist / mish tables with exact chunk ranges and CRC32, no offset guessing.
#include "../CompressedData.h"
#include "Xml.h"

#include <set>

namespace lib7z::archive {
namespace {

class DmgReader : public unixarc::Reader {
    struct Block {
        UInt32 type;
        UInt64 offset, packed, size;
    };
    struct File {
        std::vector<Block> blocks;
        std::optional<UInt32> crc;
    };
    std::vector<File> _files;
    UInt64 _forkOffset = 0, _forkSize = 0;

    static UInt32 crc(const Byte* data, SizeT size) {
        static const bool init = [] {
            CrcGenerateTable();
            return true;
        }();
        (void)init;
        return CrcCalc(data, size);
    }

    static auto checksum(const Byte* data) -> Result<std::optional<UInt32>> {
        UInt32 type = GetBe32(data), bits = GetBe32(data + 4);
        if (!type && !bits) {
            return std::optional<UInt32>{};
        }
        if (type != 2 || bits != 32) {
            return ErrorCode::Unsupported;
        }
        return std::optional<UInt32>{GetBe32(data + 8)};
    }

    static Result<const dmgxml::Node*> value(const dmgxml::Node& dict, const std::string& key) {
        if (dict.name != "dict" || (dict.children.size() & 1)) {
            return ErrorCode::DataError;
        }
        const dmgxml::Node* result = nullptr;
        std::set<std::string> keys;
        for (SizeT i = 0; i < dict.children.size(); i += 2) {
            const auto& name = dict.children[i];
            if (name.name != "key" || !keys.insert(name.text).second) {
                return ErrorCode::DataError;
            }
            if (name.text == key) {
                result = &dict.children[i + 1];
            }
        }
        return result;
    }

    static Result<const dmgxml::Node*> required(const dmgxml::Node& dict, const std::string& key, const char* type) {
        const dmgxml::Node* result;
        Z7_TRY_VALUE(result, value(dict, key));
        if (!result || result->name != type) {
            return ErrorCode::DataError;
        }
        return result;
    }

    static auto base64(std::string text) -> Result<std::vector<Byte>> {
        text.erase(std::remove_if(text.begin(), text.end(), [](unsigned char c) { return std::isspace(c) != 0; }),
                   text.end());
        if (text.size() % 4) {
            return ErrorCode::DataError;
        }
        const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::vector<Byte> bytes;
        for (SizeT i = 0; i < text.size(); i += 4) {
            UInt32 bits = 0;
            unsigned padding = 0;
            for (unsigned j = 0; j < 4; ++j) {
                char c = text[i + j];
                if (c == '=') {
                    if (j < 2 || i + 4 != text.size()) {
                        return ErrorCode::DataError;
                    }
                    ++padding;
                    bits <<= 6;
                } else {
                    auto at = alphabet.find(c);
                    if (at == std::string::npos || padding) {
                        return ErrorCode::DataError;
                    }
                    bits = bits << 6 | UInt32(at);
                }
            }
            bytes.push_back(Byte(bits >> 16));
            if (padding < 2) {
                bytes.push_back(Byte(bits >> 8));
            }
            if (!padding) {
                bytes.push_back(Byte(bits));
            }
        }
        return bytes;
    }

    static std::string extension(std::string name) {
        auto begin = name.find('(');
        if (begin != std::string::npos) {
            auto end = name.find(')', begin + 1);
            if (end != std::string::npos) {
                name = name.substr(begin + 1, end - begin - 1);
            }
        }
        auto colon = name.find(':');
        if (colon != std::string::npos) {
            name.resize(colon);
        }
        name = dmgxml::trim(name);
        const std::pair<const char*, const char*> names[] = {{"Apple_HFS", "hfs"},   {"Apple_HFSX", "hfsx"},
                                                             {"Apple_APFS", "apfs"}, {"Apple_Free", "free"},
                                                             {"Apple_ISO", "iso"},   {"Apple_UFS", "ufs"}};
        for (const auto& entry : names) {
            if (name == entry.first) {
                return entry.second;
            }
        }
        for (char& c : name) {
            if (c == '/' || c == '\\' || !c) {
                c = '_';
            }
        }
        return name;
    }

    auto parse() -> VoidResult {
        (void)crc(nullptr, 0);
        if (_size < 512) {
            return ErrorCode::NoArchive;
        }
        Byte trailer[512];
        Z7_TRY(read(_size - 512, trailer, 512));
        bool front = false;
        if (std::memcmp(trailer, "koly", 4)) {
            Z7_TRY(read(0, trailer, 512));
            if (std::memcmp(trailer, "koly", 4)) {
                return ErrorCode::NoArchive;
            }
            front = true;
        }
        if (GetBe32(trailer + 4) != 4 || GetBe32(trailer + 8) != 512) {
            return ErrorCode::Unsupported;
        }
        UInt32 segments = GetBe32(trailer + 60);
        if (segments > 1) {
            return ErrorCode::Unsupported;
        }
        UInt64 limit = front ? _size : _size - 512;
        _forkOffset = GetBe64(trailer + 24);
        _forkSize = GetBe64(trailer + 32);
        UInt64 xmlOffset = GetBe64(trailer + 216), xmlSize = GetBe64(trailer + 224), sectors = GetBe64(trailer + 492);
        if (_forkOffset > limit || _forkSize > limit - _forkOffset || xmlOffset > limit ||
            xmlSize > limit - xmlOffset) {
            return ErrorCode::UnexpectedEnd;
        }
        if (!xmlSize || xmlSize > (16u << 20)) {
            return ErrorCode::Unsupported;
        }
        if (_forkOffset < xmlOffset + xmlSize && xmlOffset < _forkOffset + _forkSize) {
            return ErrorCode::DataError;
        }
        auto packedChecksum = checksum(trailer + 80), masterChecksum = checksum(trailer + 352);
        if (!packedChecksum) {
            return packedChecksum.error();
        }
        if (!masterChecksum) {
            return masterChecksum.error();
        }
        if (packedChecksum.value()) {

            static const bool init = [] {
                CrcGenerateTable();
                return true;
            }();
            (void)init;
            UInt32 state = CRC_INIT_VAL;
            Byte bytes[65536];
            UInt64 position = 0;
            while (position < _forkSize) {
                SizeT size = (SizeT)std::min<UInt64>(sizeof(bytes), _forkSize - position);
                Z7_TRY(read(_forkOffset + position, bytes, size));
                state = CrcUpdate(state, bytes, size);
                position += size;
            }
            if (CRC_GET_DIGEST(state) != *packedChecksum.value()) {
                return ErrorCode::CRCError;
            }
        }
        std::vector<Byte> xml((SizeT)xmlSize);
        Z7_TRY(read(xmlOffset, xml.data(), xml.size()));
        std::string text(xml.begin(), xml.end());
        auto doctype = text.find("<!DOCTYPE");
        if (doctype != std::string::npos) {
            auto end = text.find('>', doctype);
            if (end == std::string::npos || text.substr(doctype, end - doctype).find('[') != std::string::npos ||
                text.compare(doctype + 10, 5, "plist")) {
                return ErrorCode::Unsupported;
            }
            text.erase(doctype, end - doctype + 1);
        }
        auto root = dmgxml::Parser(text).parse();
        if (!root) {
            return root.error();
        }
        if (root->name != "plist") {
            return ErrorCode::DataError;
        }
        auto dict = root->required("dict");
        if (!dict) {
            return dict.error();
        }
        auto resources = required(**dict, "resource-fork", "dict");
        if (!resources) {
            return resources.error();
        }
        auto blkxResult = required(**resources, "blkx", "array");
        if (!blkxResult) {
            return blkxResult.error();
        }
        const auto& blkx = **blkxResult;
        if (blkx.children.empty() || blkx.children.size() > 4096) {
            return ErrorCode::DataError;
        }
        std::vector<Byte> checksums;
        for (SizeT index = 0; index < blkx.children.size(); ++index) {
            const auto& entry = blkx.children[index];
            auto dataNode = required(entry, "Data", "data");
            if (!dataNode) {
                return dataNode.error();
            }
            auto data = base64((*dataNode)->text);
            if (!data) {
                return data.error();
            }
            const auto& table = data.value();
            if (table.size() < 204 || std::memcmp(table.data(), "mish", 4) || GetBe32(table.data() + 4) != 1) {
                return ErrorCode::DataError;
            }
            UInt64 first = GetBe64(table.data() + 8), count = GetBe64(table.data() + 16),
                   packStart = GetBe64(table.data() + 24);
            UInt32 blocks = GetBe32(table.data() + 200);
            if (count > UInt64(INT64_MAX) / 512 || first > sectors || count > sectors - first || !blocks ||
                UInt64(blocks) * 40 + 204 != table.size() || packStart > _forkSize) {
                return ErrorCode::DataError;
            }
            auto expected = checksum(table.data() + 64);
            if (!expected) {
                return expected.error();
            }
            UInt32 checksumBits = GetBe32(table.data() + 68);
            if (checksumBits) {
                checksums.insert(checksums.end(), table.begin() + 72, table.begin() + 72 + checksumBits / 8);
            }
            File file;
            file.crc = expected.value();
            unixarc::Member member;
            member.item.size = count * 512;
            auto nameResult = value(entry, "Name");
            if (!nameResult) {
                return nameResult.error();
            }
            const auto* name = *nameResult;
            if (!name || name->name != "string") {
                auto fallback = value(entry, "CFName");
                if (!fallback) {
                    return fallback.error();
                }
                name = *fallback;
            }
            std::string suffix = name ? extension(name->text) : "";
            std::string id = std::to_string(index);
            SizeT digits = std::to_string(blkx.children.size() - 1).size();
            if (id.size() < digits) {
                id.insert(0, digits - id.size(), '0');
            }
            member.item.name = id + (suffix.empty() ? "" : "." + suffix);
            UInt64 position = 0;
            bool ended = false, fullCrc = true;
            for (UInt32 i = 0; i < blocks; ++i) {
                const Byte* record = table.data() + 204 + UInt64(i) * 40;
                UInt32 type = GetBe32(record);
                UInt64 at = GetBe64(record + 8), length = GetBe64(record + 16), offset = GetBe64(record + 24),
                       packed = GetBe64(record + 32);
                if (at != position / 512 || length > UInt64(INT64_MAX) / 512) {
                    return ErrorCode::DataError;
                }
                if (type == 0x7FFFFFFE) {
                    if (length) {
                        return ErrorCode::DataError;
                    }
                    continue;
                }
                if (type == 0xFFFFFFFF) {
                    if (i + 1 != blocks || length) {
                        return ErrorCode::DataError;
                    }
                    ended = true;
                    break;
                }
                UInt64 unpacked = length * 512;
                if (!unpacked || unpacked > member.item.size - position) {
                    return ErrorCode::DataError;
                }
                if (type == 0 || type == 2) {
                    if (packed) {
                        return ErrorCode::DataError;
                    }
                    if (type == 2) {
                        fullCrc = false;
                    }
                    offset = 0;
                } else {
                    if (offset > _forkSize - packStart || packed > _forkSize - packStart - offset) {
                        return ErrorCode::UnexpectedEnd;
                    }
                    if (type == 1 && packed != unpacked) {
                        return ErrorCode::DataError;
                    }
                    if (type != 1 && (packed > single::kLimit || unpacked > single::kLimit)) {
                        return ErrorCode::Unsupported;
                    }
                    offset += _forkOffset + packStart;
                }
                file.blocks.push_back({type, offset, packed, unpacked});
                member.item.packedSize += packed;
                position += unpacked;
            }
            if (!ended || position != member.item.size) {
                return ErrorCode::DataError;
            }
            if (file.crc && fullCrc) {
                member.item.crc = *file.crc;
            }
            _members.push_back(std::move(member));
            _files.push_back(std::move(file));
        }
        if (masterChecksum.value() && crc(checksums.data(), checksums.size()) != *masterChecksum.value()) {
            return ErrorCode::CRCError;
        }
        _opened = true;
        return {};
    }

    static auto adc(const std::vector<Byte>& data, UInt64 expected) -> Result<std::vector<Byte>> {
        std::vector<Byte> bytes;
        SizeT at = 0;
        while (bytes.size() < expected) {
            if (at == data.size()) {
                return ErrorCode::UnexpectedEnd;
            }
            Byte code = data[at++];
            if (code & 128) {
                unsigned length = (code & 127) + 1;
                if (length > expected - bytes.size() || length > data.size() - at) {
                    return ErrorCode::UnexpectedEnd;
                }
                bytes.insert(bytes.end(), data.begin() + at, data.begin() + at + length);
                at += length;
            } else {
                if (at == data.size()) {
                    return ErrorCode::UnexpectedEnd;
                }
                UInt32 distance = data[at++], length;
                if (code & 64) {
                    if (at == data.size()) {
                        return ErrorCode::UnexpectedEnd;
                    }
                    distance = distance << 8 | data[at++];
                    length = (code & 63) + 4;
                } else {
                    distance |= UInt32(code & 3) << 8;
                    length = (code >> 2) + 3;
                }
                if (distance >= bytes.size() || length > expected - bytes.size()) {
                    return ErrorCode::DataError;
                }
                for (UInt32 i = 0; i < length; ++i) {
                    bytes.push_back(bytes[bytes.size() - distance - 1]);
                }
            }
        }
        if (at != data.size()) {
            return ErrorCode::DataError;
        }
        return bytes;
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> input, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(input)));
        auto result = parse();
        if (!result) {
            close();
        }
        return result;
    }

    auto close() -> void override {
        unixarc::Reader::close();
        _files.clear();
        _forkOffset = _forkSize = 0;
    }

    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback)) {
            return ErrorCode::InvalidArg;
        }
        bool all = count == UINT32_MAX;
        if (all) {
            count = (UInt32)_files.size();
        }
        for (UInt32 i = 0; i < count; ++i) {
            if (!all && indices[i] >= _files.size()) {
                return ErrorCode::InvalidArg;
            }
        }
        if (callback && count && !callback->onProgress(nullptr, nullptr)) {
            return ErrorCode::ProgressAbort;
        }
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            const auto& file = _files[index];
            UInt32 state = CRC_INIT_VAL;
            UInt64 total = 0;
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                Z7_TRY(callback->getStream(index, &output, 0));
            }
            Byte buffer[65536]{};
            for (const auto& block : file.blocks) {
                if (block.type == 0 || block.type == 2 || block.type == 1) {
                    UInt64 position = 0;
                    while (position < block.size) {
                        SizeT size = (SizeT)std::min<UInt64>(sizeof(buffer), block.size - position);
                        if (block.type == 1) {
                            Z7_TRY(read(block.offset + position, buffer, size));
                        } else {
                            std::memset(buffer, 0, size);
                        }
                        if (block.type != 2) {
                            state = CrcUpdate(state, buffer, size);
                        }
                        if (output) {
                            Z7_TRY(output->writeExact(buffer, size));
                        }
                        position += size;
                        total += size;
                        if (callback && !callback->onProgress(nullptr, &total)) {
                            return ErrorCode::ProgressAbort;
                        }
                    }
                } else {
                    std::vector<Byte> packedBytes((SizeT)block.packed), bytes;
                    Z7_TRY(read(block.offset, packedBytes.data(), packedBytes.size()));
                    if (block.type == 0x80000005) {
                        auto value = packed::zlib(packedBytes.data(), packedBytes.size(), block.size);
                        if (!value) {
                            return value.error();
                        }
                        bytes = std::move(value.value());
                    } else if (block.type == 0x80000006 || block.type == 0x80000007) {
                        auto decoder =
                            core::CodecRegistry::instance().createDecoder(block.type == 0x80000006 ? 0x40202 : 0x40207);
                        if (!decoder) {
                            return ErrorCode::Unsupported;
                        }
                        io::MemoryReader input(packedBytes);
                        packed::Sink sink((SizeT)block.size);
                        Z7_TRY(decoder->code(input, sink, block.packed, block.size, callback));
                        bytes = std::move(sink.bytes);
                    } else if (block.type == 0x80000004) {
                        auto value = adc(packedBytes, block.size);
                        if (!value) {
                            return value.error();
                        }
                        bytes = std::move(value.value());
                    } else {
                        return ErrorCode::Unsupported;
                    }
                    if (bytes.size() != block.size) {
                        return ErrorCode::DataError;
                    }
                    state = CrcUpdate(state, bytes.data(), bytes.size());
                    if (output) {
                        Z7_TRY(output->writeExact(bytes.data(), bytes.size()));
                    }
                    total += bytes.size();
                    if (callback && !callback->onProgress(nullptr, &total)) {
                        return ErrorCode::ProgressAbort;
                    }
                }
            }
            if (file.crc && CRC_GET_DIGEST(state) != *file.crc) {
                return ErrorCode::CRCError;
            }
            if (callback) {
                Z7_TRY(callback->setOperationResult(0));
            }
        }
        return {};
    }
};

struct Register {
    Register() {
        RegisterReadOnlyHandler("Dmg", {"dmg"}, {}, 0, 0, [] { return std::make_unique<DmgReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
