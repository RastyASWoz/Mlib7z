// WIM 1.13 / 0.14: binary resource table and image metadata, no COM.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "CpuArch.h"
#include "Sha1.h"

#include <algorithm>
#include <array>
#include <map>
#include <set>

namespace lib7z::archive {
namespace {
using WimHash = std::array<Byte, SHA1_DIGEST_SIZE>;
struct WimResource {
    UInt64 packed = 0, offset = 0, size = 0;
    Byte flags = 0;
    Int32 solid = -1;
};
struct WimFile {
    ArchiveItem item;
    WimHash hash{};
};
WimResource resource(const Byte* p) {
    return {GetUi64(p) & 0x00FFFFFFFFFFFFFFull, GetUi64(p + 8), GetUi64(p + 16), p[7]};
}
WimHash hashOf(const Byte* data, SizeT size) {
    CSha1 state;
    Sha1_Init(&state);
    Sha1_Update(&state, data, size);
    WimHash result;
    Sha1_Final(&state, result.data());
    return result;
}
bool emptyHash(const WimHash& hash) {
    return std::all_of(hash.begin(), hash.end(), [](Byte b) { return b == 0; });
}

class WimReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _length = 0;
    UInt32 _method = 0, _chunk = 32768;
    unsigned _chunkBits = 15;
    std::map<WimHash, WimResource> _resources;
    std::vector<WimFile> _files;
    WimHash _cachedHash{};
    std::vector<Byte> _cached;
    bool _hasCache = false;
    struct Solid {
        WimResource entry;
        UInt64 size;
    };
    std::vector<Solid> _solids;
    Int32 _cachedSolid = -1;
    std::vector<Byte> _solidData;
    WimResource _integrity;
    UInt64 _integrityEnd = 0;
    auto chunk(const Byte* input, SizeT inputSize, SizeT outputSize, UInt32 method, unsigned bits)
        -> Result<std::vector<Byte>> {
        if (inputSize == outputSize)
            return std::vector<Byte>(input, input + inputSize);
        if (!inputSize || inputSize >= (UInt64(1) << bits))
            return ErrorCode::DataError;
        auto decoder = core::CodecRegistry::instance().createDecoder(method);
        if (!decoder)
            return ErrorCode::Unsupported;
        if (method == 0x40205) {
            Byte property = (Byte)bits;
            Z7_TRY(decoder->setDecoderProperties(&property, 1));
            codec::CoderProperty prop{codec::CoderPropID::WimMode, true};
            Z7_TRY(decoder->setProperties(&prop, 1));
        }
        io::MemoryReader source(input, inputSize);
        io::MemoryWriter destination;
        Z7_TRY(decoder->code(source, destination, inputSize, outputSize, nullptr));
        if (destination.size() != outputSize)
            return ErrorCode::DataError;
        return destination.takeBuffer();
    }
    auto solid(UInt32 index) -> VoidResult {
        if (_cachedSolid == (Int32)index)
            return {};
        _cachedSolid = -1;
        _solidData.clear();
        const auto& entry = _solids[index].entry;
        std::vector<Byte> packed((SizeT)entry.packed);
        Z7_TRY(read(entry.offset, packed.data(), packed.size()));
        if (packed.size() < 16)
            return ErrorCode::DataError;
        UInt64 total = GetUi64(packed.data());
        UInt32 chunkSize = GetUi32(packed.data() + 8), methodIndex = GetUi32(packed.data() + 12);
        if (!total || total > SIZE_MAX || chunkSize < 4096 || chunkSize > (1u << 26) || (chunkSize & (chunkSize - 1)))
            return ErrorCode::DataError;
        unsigned bits = 0;
        for (UInt32 n = chunkSize; n > 1; n >>= 1)
            ++bits;
        if (methodIndex < 1 || methodIndex > 3)
            return ErrorCode::Unsupported;
        UInt64 count = (total - 1) / chunkSize + 1;
        if (count > (packed.size() - 16) / 4)
            return ErrorCode::DataError;
        SizeT position = 16 + (SizeT)count * 4;
        for (SizeT i = 0; i < count; ++i) {
            SizeT length = GetUi32(packed.data() + 16 + i * 4);
            if (length > packed.size() - position)
                return ErrorCode::DataError;
            auto decoded =
                chunk(packed.data() + position, length, (SizeT)std::min<UInt64>(chunkSize, total - _solidData.size()),
                      0x40203 + methodIndex, bits);
            if (!decoded)
                return decoded.error();
            _solidData.insert(_solidData.end(), decoded.value().begin(), decoded.value().end());
            position += length;
        }
        if (position != packed.size() || _solidData.size() != total)
            return ErrorCode::DataError;
        _cachedSolid = (Int32)index;
        return {};
    }
    auto integrity() -> VoidResult {
        if (!_integrity.size)
            return {};
        auto data = unpack(_integrity);
        if (!data)
            return data.error();
        const auto& bytes = data.value();
        if (bytes.size() < 12 || GetUi32(bytes.data()) != bytes.size())
            return ErrorCode::DataError;
        UInt32 count = GetUi32(bytes.data() + 4), chunkSize = GetUi32(bytes.data() + 8);
        if (!chunkSize || _integrityEnd < 208 || count != (_integrityEnd - 208 + chunkSize - 1) / chunkSize ||
            count != (bytes.size() - 12) / 20 || (bytes.size() - 12) % 20)
            return ErrorCode::DataError;
        UInt64 position = 208;
        Byte buffer[65536];
        for (UInt32 i = 0; i < count; ++i) {
            UInt64 remaining = std::min<UInt64>(chunkSize, _integrityEnd - position);
            CSha1 state;
            Sha1_Init(&state);
            while (remaining) {
                SizeT length = (SizeT)std::min<UInt64>(remaining, sizeof(buffer));
                Z7_TRY(read(position, buffer, length));
                Sha1_Update(&state, buffer, length);
                position += length;
                remaining -= length;
            }
            WimHash digest;
            Sha1_Final(&state, digest.data());
            if (!std::equal(digest.begin(), digest.end(), bytes.data() + 12 + (SizeT)i * 20))
                return ErrorCode::CRCError;
        }
        return {};
    }

    auto read(UInt64 offset, Byte* data, SizeT size) -> VoidResult {
        if (offset > _length || size > _length - offset)
            return ErrorCode::UnexpectedEnd;
        auto result = _stream->readAt(offset, data, size);
        if (!result || result.value() != size)
            return ErrorCode::UnexpectedEnd;
        return {};
    }
    auto validResource(const WimResource& entry) const -> VoidResult {
        if (entry.solid >= 0) {
            if ((SizeT)entry.solid >= _solids.size() || entry.offset > _solids[entry.solid].size ||
                entry.size > _solids[entry.solid].size - entry.offset)
                return ErrorCode::DataError;
            return {};
        }
        if (entry.flags & (8 | 16))
            return ErrorCode::Unsupported; // spanned / solid resources
        if (entry.flags & ~Byte(7))
            return ErrorCode::Unsupported;
        if (entry.offset > _length || entry.packed > _length - entry.offset)
            return ErrorCode::UnexpectedEnd;
        if (entry.size > SIZE_MAX || entry.packed > SIZE_MAX)
            return ErrorCode::OutOfMemory;
        if (!(entry.flags & 4) && entry.packed != entry.size)
            return ErrorCode::DataError;
        return {};
    }
    auto unpack(const WimResource& entry) -> Result<std::vector<Byte>> {
        Z7_TRY(validResource(entry));
        if (entry.solid >= 0) {
            Z7_TRY(solid((UInt32)entry.solid));
            return std::vector<Byte>(_solidData.begin() + (SizeT)entry.offset,
                                     _solidData.begin() + (SizeT)(entry.offset + entry.size));
        }
        std::vector<Byte> packed((SizeT)entry.packed);
        Z7_TRY(read(entry.offset, packed.data(), packed.size()));
        if (!(entry.flags & 4))
            return packed;
        if (!_method || !entry.size)
            return ErrorCode::DataError;
        UInt64 chunks = (entry.size - 1) / _chunk + 1;
        SizeT width = entry.size < (UInt64(1) << 32) ? 4 : 8;
        if (chunks - 1 > packed.size() / width)
            return ErrorCode::DataError;
        SizeT table = (SizeT)(chunks - 1) * width, payload = packed.size() - table;
        std::vector<Byte> decoded;
        UInt64 previous = 0;
        for (UInt64 i = 0; i < chunks; ++i) {
            UInt64 next = payload;
            if (i + 1 < chunks)
                next =
                    width == 4 ? GetUi32(packed.data() + (SizeT)i * width) : GetUi64(packed.data() + (SizeT)i * width);
            if (next < previous || next > payload)
                return ErrorCode::DataError;
            SizeT inputSize = (SizeT)(next - previous);
            SizeT outputSize = (SizeT)std::min<UInt64>(_chunk, entry.size - decoded.size());
            const Byte* input = packed.data() + table + (SizeT)previous;
            auto result = chunk(input, inputSize, outputSize, _method, _chunkBits);
            if (!result)
                return result.error();
            decoded.insert(decoded.end(), result.value().begin(), result.value().end());
            previous = next;
        }
        if (decoded.size() != entry.size)
            return ErrorCode::DataError;
        return decoded;
    }
    auto load(const WimHash& hash) -> VoidResult {
        if (_hasCache && hash == _cachedHash)
            return {};
        _hasCache = false;
        _cached.clear();
        if (!emptyHash(hash)) {
            auto found = _resources.find(hash);
            if (found == _resources.end())
                return ErrorCode::DataError;
            auto result = unpack(found->second);
            if (!result)
                return result.error();
            if (hashOf(result.value().data(), result.value().size()) != hash)
                return ErrorCode::CRCError;
            _cached = std::move(result.value());
        }
        _cachedHash = hash;
        _hasCache = true;
        return {};
    }
    auto metadata(const std::vector<Byte>& bytes, const std::string& prefix) -> VoidResult {
        if (bytes.size() < 8)
            return ErrorCode::DataError;
        UInt32 securitySize = GetUi32(bytes.data()), securityCount = GetUi32(bytes.data() + 4);
        if (!securitySize && securityCount)
            return ErrorCode::DataError;
        if (securitySize && (securitySize < 8 || securitySize > bytes.size() || securityCount > (securitySize - 8) / 8))
            return ErrorCode::DataError;
        UInt64 sum = 8 + UInt64(securityCount) * 8;
        for (UInt32 i = 0; i < securityCount; ++i) {
            UInt64 size = GetUi64(bytes.data() + 8 + (SizeT)i * 8);
            if (sum > securitySize || size > securitySize - sum)
                return ErrorCode::DataError;
            sum += size;
        }
        if (securitySize && sum != securitySize)
            return ErrorCode::DataError;
        SizeT first = (std::max<SizeT>(securitySize, 8) + 7) & ~SizeT(7);
        struct Directory {
            UInt64 offset;
            std::string path;
            bool root;
        };
        std::vector<Directory> directories{{first, prefix, true}};
        std::map<SizeT, SizeT> occupied;
        auto claim = [&](SizeT start, SizeT end) {
            auto next = occupied.lower_bound(start);
            if (next != occupied.end() && next->first < end)
                return false;
            if (next != occupied.begin() && std::prev(next)->second > start)
                return false;
            occupied.emplace(start, end);
            return true;
        };
        auto getName = [&](const Byte* record, SizeT length, SizeT start, UInt16 size) -> Result<std::string> {
            if ((size & 1) || start > length || size + SizeT(2) > length - start || GetUi16(record + start + size))
                return ErrorCode::DataError;
            std::vector<UInt16> name;
            for (SizeT i = 0; i < size; i += 2) {
                UInt16 value = GetUi16(record + start + i);
                if (!value || value == '/' || value == '\\')
                    return ErrorCode::DataError;
                name.push_back(value);
            }
            auto result = text::utf16ToUtf8(name.data(), name.size());
            if (result == "." || result == "..")
                return ErrorCode::DataError;
            return result;
        };
        for (SizeT directoryIndex = 0; directoryIndex < directories.size(); ++directoryIndex) {
            Directory directory = directories[directoryIndex];
            if (directory.path.size() > 32768)
                return ErrorCode::Unsupported;
            UInt64 position = directory.offset;
            bool rootSeen = false;
            for (;;) {
                if (position < first || position > bytes.size() || bytes.size() - position < 8 || (position & 7))
                    return ErrorCode::DataError;
                const Byte* p = bytes.data() + (SizeT)position;
                UInt64 length = GetUi64(p);
                if (!length) {
                    if (!claim((SizeT)position, (SizeT)position + 8))
                        return ErrorCode::DataError;
                    break;
                }
                if ((length & 7) || length < 104 || length > bytes.size() - position ||
                    !claim((SizeT)position, (SizeT)(position + length)))
                    return ErrorCode::DataError;
                UInt16 nameSize = GetUi16(p + 100), shortSize = GetUi16(p + 98), streams = GetUi16(p + 96);
                auto name = getName(p, (SizeT)length, 102, nameSize);
                if (!name)
                    return name.error();
                if (shortSize) {
                    auto shortName = getName(p, (SizeT)length, 102 + nameSize + (nameSize ? 2 : 0), shortSize);
                    if (!shortName)
                        return shortName.error();
                }
                bool root = directory.root && !rootSeen;
                rootSeen = true;
                if (root != name.value().empty())
                    return ErrorCode::DataError;
                WimFile file;
                file.item.attrib = GetUi32(p + 8);
                file.item.isDir = (file.item.attrib.value() & 0x10) != 0;
                if (root && !file.item.isDir)
                    return ErrorCode::DataError;
                file.item.name = root ? directory.path : directory.path + name.value();
                file.item.cTime = time::fromNtfs(GetUi64(p + 40));
                file.item.aTime = time::fromNtfs(GetUi64(p + 48));
                file.item.mTime = time::fromNtfs(GetUi64(p + 56));
                std::copy_n(p + 64, file.hash.size(), file.hash.begin());
                UInt64 child = GetUi64(p + 16);
                if (child) {
                    if (!file.item.isDir)
                        return ErrorCode::DataError;
                    directories.push_back({child, root ? directory.path : file.item.name + "/", false});
                }
                position += length;
                for (UInt16 streamIndex = 0; streamIndex < streams; ++streamIndex) {
                    if (position > bytes.size() || bytes.size() - position < 40)
                        return ErrorCode::DataError;
                    const Byte* alternate = bytes.data() + (SizeT)position;
                    UInt64 alternateSize = GetUi64(alternate);
                    if ((alternateSize & 7) || alternateSize < 40 || alternateSize > bytes.size() - position ||
                        !claim((SizeT)position, (SizeT)(position + alternateSize)))
                        return ErrorCode::DataError;
                    auto streamName = getName(alternate, (SizeT)alternateSize, 38, GetUi16(alternate + 36));
                    if (!streamName)
                        return streamName.error();
                    WimHash hash;
                    std::copy_n(alternate + 16, hash.size(), hash.begin());
                    if (streamName.value().empty())
                        file.hash = hash;
                    else {
                        WimFile streamFile;
                        streamFile.item = file.item;
                        streamFile.item.isDir = false;
                        streamFile.item.name += ":" + streamName.value();
                        streamFile.hash = hash;
                        Z7_TRY(addFile(std::move(streamFile)));
                    }
                    position += alternateSize;
                }
                if (!root)
                    Z7_TRY(addFile(std::move(file)));
            }
        }
        return {};
    }
    auto addFile(WimFile file) -> VoidResult {
        if (!file.item.isDir && !emptyHash(file.hash)) {
            auto stream = _resources.find(file.hash);
            if (stream == _resources.end())
                return ErrorCode::DataError;
            file.item.size = stream->second.size;
            file.item.packedSize = stream->second.packed;
        }
        _files.push_back(std::move(file));
        return {};
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        _stream = std::move(stream);
        auto size = _stream->size();
        if (!size)
            return size.error();
        _length = size.value();
        if (_length < 208)
            return ErrorCode::NoArchive;
        Byte header[208];
        Z7_TRY(read(0, header, sizeof(header)));
        if (std::memcmp(header, "MSWIM\0\0\0", 8))
            return ErrorCode::NoArchive;
        UInt32 version = GetUi32(header + 12), flags = GetUi32(header + 16), images = GetUi32(header + 44);
        if (GetUi32(header + 8) != 208 || (version != 0x10D00 && version != 0xE00))
            return ErrorCode::Unsupported;
        if (GetUi16(header + 40) != 1 || GetUi16(header + 42) != 1)
            return ErrorCode::Unsupported;
        if (flags & 0x40)
            return ErrorCode::DataError; // incomplete capture
        UInt32 method = flags & 0xFFFE0000;
        if (method == 0x20000 || method == 0x200000)
            _method = 0x40204;
        else if (method == 0x40000)
            _method = 0x40205;
        else if (method == 0x80000)
            _method = 0x40206;
        else if (method)
            return ErrorCode::Unsupported;
        _chunk = GetUi32(header + 20);
        if (!_chunk)
            _chunk = 32768;
        if ((_chunk & (_chunk - 1)) || _chunk < 4096 || _chunk > (1u << 26))
            return ErrorCode::DataError;
        _chunkBits = 0;
        for (UInt32 n = _chunk; n > 1; n >>= 1)
            ++_chunkBits;
        WimResource table = resource(header + 48), xml = resource(header + 72), integrity = resource(header + 124);
        Z7_TRY(validResource(xml));
        Z7_TRY(validResource(integrity));
        auto entries = unpack(table);
        if (!entries)
            return entries.error();
        if (entries.value().size() % 50)
            return ErrorCode::DataError;
        struct Image {
            WimResource entry;
            WimHash hash;
        };
        std::vector<Image> metadataStreams;
        struct Stream {
            WimResource entry;
            WimHash hash;
        };
        std::vector<Stream> streams;
        for (SizeT offset = 0; offset < entries.value().size(); offset += 50) {
            const Byte* p = entries.value().data() + offset;
            if (GetUi16(p + 24) != 1)
                return ErrorCode::Unsupported;
            WimHash hash;
            std::copy_n(p + 30, hash.size(), hash.begin());
            streams.push_back({resource(p), hash});
        }
        for (SizeT i = 0; i < streams.size();) {
            auto entry = streams[i].entry;
            if (entry.flags == 16) {
                SizeT end = i;
                while (end < streams.size() && streams[end].entry.flags == 16)
                    ++end;
                UInt64 runSize = 0;
                struct Part {
                    UInt64 start;
                    UInt32 index;
                };
                std::vector<Part> parts;
                for (SizeT j = i; j < end; ++j) {
                    const auto& physical = streams[j].entry;
                    if (physical.size != (UInt64(1) << 32))
                        continue;
                    if (!emptyHash(streams[j].hash) || physical.offset > _length ||
                        physical.packed > _length - physical.offset || physical.packed < 16 ||
                        physical.packed > SIZE_MAX)
                        return ErrorCode::DataError;
                    Byte solidHeader[16];
                    Z7_TRY(read(physical.offset, solidHeader, 16));
                    UInt64 solidSize = GetUi64(solidHeader);
                    if (!solidSize || solidSize > SIZE_MAX || solidSize > UINT64_MAX - runSize)
                        return ErrorCode::DataError;
                    parts.push_back({runSize, (UInt32)_solids.size()});
                    _solids.push_back({physical, solidSize});
                    runSize += solidSize;
                }
                for (SizeT j = i; j < end; ++j) {
                    auto logical = streams[j].entry;
                    if (logical.size == (UInt64(1) << 32))
                        continue;
                    if (logical.size || emptyHash(streams[j].hash))
                        return ErrorCode::DataError;
                    auto part = std::upper_bound(parts.begin(), parts.end(), logical.offset,
                                                 [](UInt64 offset, const Part& value) { return offset < value.start; });
                    if (part == parts.begin())
                        return ErrorCode::DataError;
                    --part;
                    logical.offset -= part->start;
                    logical.size = logical.packed;
                    logical.solid = (Int32)part->index;
                    Z7_TRY(validResource(logical));
                    if (!_resources.emplace(streams[j].hash, logical).second)
                        return ErrorCode::DataError;
                }
                i = end;
            } else {
                Z7_TRY(validResource(entry));
                if (entry.flags & 2)
                    metadataStreams.push_back({entry, streams[i].hash});
                else if (!_resources.emplace(streams[i].hash, entry).second)
                    return ErrorCode::DataError;
                ++i;
            }
        }
        _integrity = integrity;
        _integrityEnd = table.offset + table.packed;
        if (!images || metadataStreams.size() != images)
            return ErrorCode::DataError;
        for (SizeT image = 0; image < metadataStreams.size(); ++image) {
            auto bytes = unpack(metadataStreams[image].entry);
            if (!bytes)
                return bytes.error();
            if (hashOf(bytes.value().data(), bytes.value().size()) != metadataStreams[image].hash)
                return ErrorCode::CRCError;
            std::string prefix = images == 1 ? "" : std::to_string(image + 1) + "/";
            if (images > 1) {
                WimFile directory;
                directory.item.name = std::to_string(image + 1);
                directory.item.isDir = true;
                _files.push_back(directory);
            }
            Z7_TRY(metadata(bytes.value(), prefix));
        }
        if (images > 1 && xml.size) {
            auto data = unpack(xml);
            if (!data)
                return data.error();
            WimFile file;
            file.item.name = "[1].xml";
            file.hash = hashOf(data.value().data(), data.value().size());
            _resources.emplace(file.hash, xml);
            Z7_TRY(addFile(std::move(file)));
        }
        return {};
    }
    auto close() -> void override {
        _stream.reset();
        _resources.clear();
        _files.clear();
        _cached.clear();
        _hasCache = false;
        _method = 0;
        _solids.clear();
        _solidData.clear();
        _cachedSolid = -1;
        _integrity = {};
        _integrityEnd = 0;
    }
    auto numItems() const -> UInt32 override { return (UInt32)_files.size(); }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        return _files[index].item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (testMode)
            Z7_TRY(integrity());
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_files.size();
        if (!all && count && !indices)
            return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            if (index >= _files.size())
                return ErrorCode::InvalidArg;
            const auto& file = _files[index];
            if (!file.item.isDir)
                Z7_TRY(load(file.hash));
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                if (!callback)
                    return ErrorCode::InvalidArg;
                Z7_TRY(callback->getStream(index, &output, 0));
            }
            if (output && !file.item.isDir && !_cached.empty())
                Z7_TRY(output->writeExact(_cached.data(), _cached.size()));
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct WimRegistration {
    WimRegistration() {
        RegisterReadOnlyHandler("Wim", {"wim", "swm", "esd", "ppkg"}, {'M', 'S', 'W', 'I', 'M', 0, 0, 0}, 0, 0,
                                [] { return std::make_unique<WimReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
