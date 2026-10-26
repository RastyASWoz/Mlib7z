// ITSF v3 compiled help: bounded PMGL directory and LZX reset groups.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"

#include "../HandlerUtil.h"
#include "CpuArch.h"

#include <algorithm>
#include <map>

namespace lib7z::archive {
namespace {
struct ChmEntry {
    std::string name;
    UInt64 section, offset, size;
};
struct ChmSection {
    UInt64 offset = 0, packed = 0, size = 0;
    unsigned bits = 0;
    UInt32 reset = 0;
    std::vector<UInt64> blocks;
};
class ChmReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _length = 0, _content = 0;
    std::vector<ChmEntry> _entries, _files;
    std::map<std::string, SizeT> _names;
    std::vector<ChmSection> _sections;
    UInt32 _cachedSection = UINT32_MAX;
    std::vector<Byte> _cached;
    auto read(UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > _length || size > _length - offset)
            return ErrorCode::UnexpectedEnd;
        auto result = _stream->readAt(offset, bytes, size);
        if (!result || result.value() != size)
            return ErrorCode::UnexpectedEnd;
        return {};
    }
    static auto integer(const Byte*& position, const Byte* end) -> Result<UInt64> {
        UInt64 value = 0;
        while (position < end) {
            Byte next = *position++;
            if (value > (UINT64_MAX >> 7))
                return ErrorCode::DataError;
            value = (value << 7) | (next & 127);
            if (!(next & 128))
                return value;
        }
        return ErrorCode::UnexpectedEnd;
    }
    auto raw(const std::string& name) -> Result<std::vector<Byte>> {
        auto found = _names.find(name);
        if (found == _names.end())
            return ErrorCode::DataError;
        const auto& entry = _entries[found->second];
        if (entry.section || entry.offset > _length - _content || entry.size > _length - _content - entry.offset ||
            entry.size > SIZE_MAX)
            return ErrorCode::DataError;
        std::vector<Byte> bytes((SizeT)entry.size);
        Z7_TRY(read(_content + entry.offset, bytes.data(), bytes.size()));
        return bytes;
    }
    auto decode(UInt32 index) -> VoidResult {
        if (_cachedSection == index)
            return {};
        _cached.clear();
        _cachedSection = UINT32_MAX;
        if (!index || index >= _sections.size())
            return ErrorCode::DataError;
        const auto& section = _sections[index];
        if (!section.bits || !section.reset)
            return ErrorCode::Unsupported;
        std::unique_ptr<codec::ICoder> decoder;
        UInt64 count = section.size / 32768 + (section.size % 32768 != 0);
        for (UInt64 block = 0; block < count; ++block) {
            if (!(block % section.reset)) {
                decoder = core::CodecRegistry::instance().createDecoder(0x40205);
                if (!decoder)
                    return ErrorCode::Unsupported;
                Byte bits = (Byte)section.bits;
                Z7_TRY(decoder->setDecoderProperties(&bits, 1));
                codec::CoderProperty prop{codec::CoderPropID::KeepHistory, true};
                Z7_TRY(decoder->setProperties(&prop, 1));
            }
            UInt64 start = section.blocks[(SizeT)block],
                   end = block + 1 < section.blocks.size() ? section.blocks[(SizeT)block + 1] : section.packed;
            if (end <= start || end > section.packed || end - start > SIZE_MAX)
                return ErrorCode::DataError;
            std::vector<Byte> packed((SizeT)(end - start));
            Z7_TRY(read(_content + section.offset + start, packed.data(), packed.size()));
            io::MemoryReader source(packed);
            io::MemoryWriter destination;
            // CHM stores complete 32 KiB frames, including padding in the final frame.
            Z7_TRY(decoder->code(source, destination, packed.size(), 32768, nullptr));
            if (destination.size() != 32768)
                return ErrorCode::DataError;
            SizeT used = (SizeT)std::min<UInt64>(32768, section.size - _cached.size());
            _cached.insert(_cached.end(), destination.buffer().begin(), destination.buffer().begin() + used);
        }
        if (_cached.size() != section.size)
            return ErrorCode::DataError;
        _cachedSection = index;
        return {};
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        _stream = std::move(stream);
        auto length = _stream->size();
        if (!length)
            return length.error();
        _length = length.value();
        if (_length < 96)
            return ErrorCode::NoArchive;
        Byte header[96];
        Z7_TRY(read(0, header, sizeof(header)));
        if (std::memcmp(header, "ITSF", 4))
            return ErrorCode::NoArchive;
        if (GetUi32(header + 4) != 3 || GetUi32(header + 8) != 96)
            return ErrorCode::Unsupported;
        UInt64 directory = GetUi64(header + 72), directorySize = GetUi64(header + 80);
        _content = GetUi64(header + 88);
        if (_content > _length || directory > _length || directorySize > _length - directory || directorySize < 84)
            return ErrorCode::DataError;
        Byte section0[24];
        UInt64 section0Offset = GetUi64(header + 56), section0Size = GetUi64(header + 64);
        if (section0Size < 24)
            return ErrorCode::DataError;
        Z7_TRY(read(section0Offset, section0, sizeof(section0)));
        if (GetUi32(section0) != 0x1FE || GetUi64(section0 + 8) > _length)
            return ErrorCode::UnexpectedEnd;
        Byte listing[84];
        Z7_TRY(read(directory, listing, sizeof(listing)));
        if (std::memcmp(listing, "ITSP", 4) || GetUi32(listing + 4) != 1)
            return ErrorCode::DataError;
        UInt32 headerSize = GetUi32(listing + 8), chunkSize = GetUi32(listing + 16), count = GetUi32(listing + 44);
        if (headerSize < 84 || headerSize > directorySize || chunkSize < 32 ||
            count > (directorySize - headerSize) / chunkSize)
            return ErrorCode::DataError;
        for (UInt32 i = 0; i < count; ++i) {
            std::vector<Byte> chunk(chunkSize);
            Z7_TRY(read(directory + headerSize + UInt64(i) * chunkSize, chunk.data(), chunk.size()));
            if (!std::memcmp(chunk.data(), "PMGI", 4))
                continue;
            if (std::memcmp(chunk.data(), "PMGL", 4))
                return ErrorCode::DataError;
            UInt32 quickref = GetUi32(chunk.data() + 4);
            if (quickref < 2 || quickref > chunkSize - 20)
                return ErrorCode::DataError;
            const Byte* position = chunk.data() + 20;
            const Byte* end = chunk.data() + chunkSize - quickref;
            UInt32 items = 0;
            while (position < end) {
                auto size = integer(position, end);
                if (!size)
                    return size.error();
                if (!size.value() || size.value() > (UInt64)(end - position))
                    return ErrorCode::DataError;
                ChmEntry entry;
                entry.name.assign(reinterpret_cast<const char*>(position), (SizeT)size.value());
                position += (SizeT)size.value();
                if (entry.name.find('\0') != std::string::npos)
                    return ErrorCode::DataError;
                auto section = integer(position, end);
                if (!section)
                    return section.error();
                entry.section = section.value();
                auto offset = integer(position, end);
                if (!offset)
                    return offset.error();
                entry.offset = offset.value();
                auto lengthValue = integer(position, end);
                if (!lengthValue)
                    return lengthValue.error();
                entry.size = lengthValue.value();
                if (!_names.emplace(entry.name, _entries.size()).second)
                    return ErrorCode::DataError;
                _entries.push_back(std::move(entry));
                ++items;
            }
            UInt16 expected = GetUi16(chunk.data() + chunk.size() - 2);
            if (expected && expected != items)
                return ErrorCode::DataError;
        }
        auto names = raw("::DataSpace/NameList");
        if (!names)
            return names.error();
        if (names.value().size() < 4)
            return ErrorCode::DataError;
        const auto& data = names.value();
        SizeT position = 4;
        UInt16 sections = GetUi16(data.data() + 2);
        for (UInt16 index = 0; index < sections; ++index) {
            if (data.size() - position < 2)
                return ErrorCode::DataError;
            UInt16 units = GetUi16(data.data() + position);
            position += 2;
            if (SizeT(units) * 2 + 2 > data.size() - position)
                return ErrorCode::DataError;
            std::vector<UInt16> name;
            for (UInt16 j = 0; j < units; ++j)
                name.push_back(GetUi16(data.data() + position + SizeT(j) * 2));
            position += SizeT(units) * 2;
            if (GetUi16(data.data() + position))
                return ErrorCode::DataError;
            position += 2;
            _sections.emplace_back();
            if (!index)
                continue;
            std::string prefix = "::DataSpace/Storage/" + text::utf16ToUtf8(name.data(), name.size()) + "/";
            auto content = _names.find(prefix + "Content");
            if (content == _names.end())
                return ErrorCode::DataError;
            const auto& entry = _entries[content->second];
            auto& section = _sections.back();
            section.offset = entry.offset;
            section.packed = entry.size;
            if (entry.section || section.offset > _length - _content ||
                section.packed > _length - _content - section.offset)
                return ErrorCode::DataError;
            auto span = raw(prefix + "SpanInfo");
            if (!span)
                return span.error();
            if (span.value().size() != 8)
                return ErrorCode::DataError;
            section.size = GetUi64(span.value().data());
            if (section.size > SIZE_MAX)
                return ErrorCode::OutOfMemory;
            auto control = raw(prefix + "ControlData");
            if (!control)
                return control.error();
            const auto& bytes = control.value();
            if (bytes.size() < 24 || std::memcmp(bytes.data() + 4, "LZXC", 4))
                return ErrorCode::Unsupported;
            UInt32 controlWords = GetUi32(bytes.data());
            if (controlWords < 5 || controlWords > (bytes.size() - 4) / 4)
                return ErrorCode::DataError;
            UInt32 version = GetUi32(bytes.data() + 8), reset = GetUi32(bytes.data() + 12),
                   window = GetUi32(bytes.data() + 16);
            if (version != 2 && version != 3)
                return ErrorCode::Unsupported;
            if (!reset || (reset & (reset - 1)) || !window || (window & (window - 1)))
                return ErrorCode::DataError;
            section.reset = reset;
            section.bits = 15;
            for (UInt32 n = window; n > 1; n >>= 1)
                ++section.bits;
            if (section.bits > 21)
                return ErrorCode::Unsupported;
            std::string resetName = prefix + "Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
            auto table = raw(resetName);
            if (!table)
                return table.error();
            const auto& values = table.value();
            if (values.size() < 40)
                return ErrorCode::DataError;
            UInt32 tableVersion = GetUi32(values.data()), entries = GetUi32(values.data() + 4);
            UInt64 blocks = section.size / 32768 + (section.size % 32768 != 0);
            if ((tableVersion != 2 && tableVersion != 3) || GetUi32(values.data() + 8) != 8 ||
                GetUi32(values.data() + 12) != 40 || entries != (values.size() - 40) / 8 || (values.size() - 40) % 8 ||
                entries < blocks || entries > blocks + 1 || GetUi64(values.data() + 16) != section.size ||
                GetUi64(values.data() + 24) != section.packed || GetUi64(values.data() + 32) != 32768)
                return ErrorCode::DataError;
            for (UInt32 j = 0; j < entries; ++j) {
                UInt64 offsetValue = GetUi64(values.data() + 40 + SizeT(j) * 8);
                if (offsetValue > section.packed || (!j && offsetValue) || (j && offsetValue < section.blocks.back()))
                    return ErrorCode::DataError;
                section.blocks.push_back(offsetValue);
            }
        }
        for (const auto& entry : _entries) {
            if (entry.section >= _sections.size())
                return ErrorCode::DataError;
            UInt64 size = entry.section ? _sections[(SizeT)entry.section].size : _length - _content;
            if (entry.offset > size || entry.size > size - entry.offset)
                return ErrorCode::DataError;
            if (entry.name.size() > 1 && entry.name.front() == '/')
                _files.push_back(entry);
        }
        return {};
    }
    auto close() -> void override {
        _stream.reset();
        _entries.clear();
        _files.clear();
        _names.clear();
        _sections.clear();
        _cached.clear();
        _cachedSection = UINT32_MAX;
    }
    auto numItems() const -> UInt32 override { return (UInt32)_files.size(); }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        ArchiveItem item;
        item.name = _files[index].name.substr(1);
        item.size = _files[index].size;
        item.isDir = item.name.back() == '/';
        if (item.isDir)
            item.name.pop_back();
        return item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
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
            std::vector<Byte> rawData;
            const Byte* data = nullptr;
            if (file.size) {
                if (file.section) {
                    Z7_TRY(decode((UInt32)file.section));
                    data = _cached.data() + (SizeT)file.offset;
                } else {
                    if (file.size > SIZE_MAX)
                        return ErrorCode::OutOfMemory;
                    rawData.resize((SizeT)file.size);
                    Z7_TRY(read(_content + file.offset, rawData.data(), rawData.size()));
                    data = rawData.data();
                }
            }
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                if (!callback)
                    return ErrorCode::InvalidArg;
                Z7_TRY(callback->getStream(index, &output, 0));
            }
            if (output && file.size)
                Z7_TRY(output->writeExact(data, (SizeT)file.size));
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct ChmRegistration {
    ChmRegistration() {
        RegisterReadOnlyHandler("Chm", {"chm", "chi", "chq", "chw"}, {'I', 'T', 'S', 'F'}, 0, 0,
                                [] { return std::make_unique<ChmReader>(); });
        RegisterReadOnlyHandler("Hxs", {"hxs", "hxi", "hxr", "hxq", "hxw", "lit"}, {'I', 'T', 'S', 'F'}, 0, 0,
                                [] { return std::make_unique<ChmReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
