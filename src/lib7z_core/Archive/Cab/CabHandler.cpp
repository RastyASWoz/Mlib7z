// Microsoft Cabinet: folder-wide decoding, real CFDATA layout and checksums.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "CabUtils.h"

#include <algorithm>
#include <vector>

namespace lib7z::archive {
namespace {
struct CabBlock {
    UInt64 data;
    UInt16 packed, unpacked;
    UInt32 checksum;
    bool checked;
};
struct CabFolder {
    UInt16 method;
    std::vector<CabBlock> blocks;
    UInt64 size = 0;
};
struct CabFile {
    std::string name;
    UInt32 size, offset;
    UInt16 folder, attributes;
    std::optional<FileTime> modified;
};

class CabReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    std::vector<CabFolder> _folders;
    std::vector<CabFile> _files;
    std::vector<Byte> _cached;
    UInt32 _cabSize = 0, _cachedFolder = UINT32_MAX;
    bool _opened = false;
    auto read(UInt64 position, Byte* bytes, SizeT size) -> VoidResult {
        if (position > _cabSize || size > _cabSize - position)
            return ErrorCode::UnexpectedEnd;
        auto result = _stream->readAt(position, bytes, size);
        if (!result || result.value() != size)
            return ErrorCode::UnexpectedEnd;
        return {};
    }
    auto name(UInt64& position) -> Result<std::string> {
        std::string result;
        while (position < _cabSize) {
            Byte value;
            Z7_TRY(read(position++, &value, 1));
            if (!value)
                return result;
            result.push_back((char)value);
        }
        return ErrorCode::UnexpectedEnd;
    }
    auto decode(UInt32 index) -> VoidResult {
        if (_cachedFolder == index)
            return {};
        _cachedFolder = UINT32_MAX;
        _cached.clear();
        if (index >= _folders.size())
            return ErrorCode::DataError;
        const auto& folder = _folders[index];
        unsigned method = folder.method & 15;
        if (method == 2 || method > 3)
            return ErrorCode::Unsupported;
        std::unique_ptr<codec::ICoder> decoder;
        if (method) {
            decoder = core::CodecRegistry::instance().createDecoder(method == 1 ? 0x40108 : 0x40205);
            if (!decoder)
                return ErrorCode::Unsupported;
            if (method == 3) {
                Byte bits = (Byte)(folder.method >> 8);
                Z7_TRY(decoder->setDecoderProperties(&bits, 1));
                codec::CoderProperty property{codec::CoderPropID::KeepHistory, true};
                Z7_TRY(decoder->setProperties(&property, 1));
            }
        }
        for (const auto& block : folder.blocks) {
            std::vector<Byte> packed(block.packed);
            Z7_TRY(read(block.data, packed.data(), packed.size()));
            if (block.checked && cabChecksum(packed.data(), packed.size()) != block.checksum)
                return ErrorCode::CRCError;
            if (method == 0) {
                if (block.packed != block.unpacked)
                    return ErrorCode::DataError;
                _cached.insert(_cached.end(), packed.begin(), packed.end());
            } else {
                SizeT offset = 0;
                if (method == 1) {
                    if (packed.size() < 2 || packed[0] != 'C' || packed[1] != 'K')
                        return ErrorCode::DataError;
                    offset = 2;
                    SizeT history = std::min<SizeT>(_cached.size(), 32768);
                    Z7_TRY(decoder->setPresetDictionary(history ? _cached.data() + _cached.size() - history : nullptr,
                                                        history));
                }
                io::MemoryReader input(packed.data() + offset, packed.size() - offset);
                io::MemoryWriter output;
                Z7_TRY(decoder->code(input, output, packed.size() - offset, block.unpacked, nullptr));
                if (output.size() != block.unpacked)
                    return ErrorCode::DataError;
                _cached.insert(_cached.end(), output.buffer().begin(), output.buffer().end());
            }
        }
        if (_cached.size() != folder.size)
            return ErrorCode::DataError;
        _cachedFolder = index;
        return {};
    }

  public:
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        _stream = std::move(stream);
        auto length = _stream->size();
        if (!length || length.value() < 36)
            return ErrorCode::NoArchive;
        Byte header[36];
        auto result = _stream->readAt(0, header, sizeof(header));
        if (!result || result.value() != sizeof(header) || std::memcmp(header, "MSCF", 4))
            return ErrorCode::NoArchive;
        _cabSize = GetUi32(header + 8);
        if (_cabSize < 36 || _cabSize > length.value() || header[25] != 1 || header[24] > 3)
            return ErrorCode::DataError;
        UInt32 filePosition = GetUi32(header + 16);
        UInt16 folderCount = GetUi16(header + 26), fileCount = GetUi16(header + 28), flags = GetUi16(header + 30);
        if (flags & ~UInt16(7))
            return ErrorCode::Unsupported;
        UInt64 position = 36;
        Byte folderReserve = 0, dataReserve = 0;
        if (flags & 4) {
            Byte reserve[4];
            Z7_TRY(read(position, reserve, 4));
            position += 4 + GetUi16(reserve);
            folderReserve = reserve[2];
            dataReserve = reserve[3];
        }
        for (unsigned flag : {1u, 2u})
            if (flags & flag) {
                auto cabinet = name(position);
                if (!cabinet)
                    return cabinet.error();
                auto disk = name(position);
                if (!disk)
                    return disk.error();
            }
        for (UInt32 i = 0; i < folderCount; ++i) {
            Byte info[8];
            Z7_TRY(read(position, info, 8));
            position += 8 + folderReserve;
            CabFolder folder;
            folder.method = GetUi16(info + 6);
            UInt64 blockPosition = GetUi32(info);
            for (UInt32 block = 0; block < GetUi16(info + 4); ++block) {
                std::vector<Byte> dataHeader(8 + dataReserve);
                Z7_TRY(read(blockPosition, dataHeader.data(), dataHeader.size()));
                CabBlock entry{blockPosition + dataHeader.size(), GetUi16(dataHeader.data() + 4),
                               GetUi16(dataHeader.data() + 6), cabChecksum(dataHeader.data(), dataHeader.size()),
                               GetUi32(dataHeader.data()) != 0};
                if (!entry.unpacked)
                    return ErrorCode::Unsupported; // spanning Cabinet data block
                if (entry.data > _cabSize || entry.packed > _cabSize - entry.data)
                    return ErrorCode::UnexpectedEnd;
                folder.size += entry.unpacked;
                folder.blocks.push_back(entry);
                blockPosition = entry.data + entry.packed;
            }
            _folders.push_back(std::move(folder));
        }
        if (position > filePosition)
            return ErrorCode::DataError;
        position = filePosition;
        for (UInt32 i = 0; i < fileCount; ++i) {
            Byte info[16];
            Z7_TRY(read(position, info, 16));
            position += 16;
            auto filename = name(position);
            if (!filename || filename.value().empty())
                return ErrorCode::DataError;
            CabFile file;
            file.size = GetUi32(info);
            file.offset = GetUi32(info + 4);
            file.folder = GetUi16(info + 8);
            file.attributes = GetUi16(info + 14);
            if (file.folder >= _folders.size())
                return ErrorCode::Unsupported;
            if (file.offset > _folders[file.folder].size || file.size > _folders[file.folder].size - file.offset)
                return ErrorCode::DataError;
            file.name = (file.attributes & 0x80) ? filename.value() : text::cp437ToUtf8(filename.value());
            std::replace(file.name.begin(), file.name.end(), static_cast<char>(92), '/');
            file.modified = time::fromDos(GetUi16(info + 10), GetUi16(info + 12));
            _files.push_back(std::move(file));
        }
        _opened = true;
        return {};
    }
    auto close() -> void override {
        _opened = false;
        _stream.reset();
        _folders.clear();
        _files.clear();
        _cached.clear();
        _cachedFolder = UINT32_MAX;
    }
    auto numItems() const -> UInt32 override { return (UInt32)_files.size(); }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (!_opened || index >= _files.size())
            return ErrorCode::InvalidArg;
        const auto& file = _files[index];
        ArchiveItem item;
        item.name = file.name;
        item.size = file.size;
        item.isDir = (file.attributes & 0x10) != 0;
        item.mTime = file.modified;
        item.attrib = (UInt32)(file.attributes & ~0x80);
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
            Z7_TRY(decode(file.folder));
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                if (!callback)
                    return ErrorCode::InvalidArg;
                Z7_TRY(callback->getStream(index, &output, 0));
            }
            if (output && file.size && !(file.attributes & 0x10))
                Z7_TRY(output->writeExact(_cached.data() + file.offset, file.size));
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct CabinetRegistration {
    CabinetRegistration() {
        RegisterReadOnlyHandler("Cab", {"cab"}, {'M', 'S', 'C', 'F'}, 0, 0,
                                [] { return std::make_unique<CabReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
