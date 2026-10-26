// GzHandler.cpp — Gzip handler (.gz, .tgz)
// Replaces: CPP/7zip/Archive/GzHandler.cpp
// Now uses DeflateDecoder + CRC32 verification

#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace lib7z::archive {
namespace {

class GzReader : public ArchiveReader {
    std::vector<Byte> _bytes;
    UInt64 _unpackSize = 0;
    UInt32 _crc = 0;
    std::string _name, _defaultName = "file";
    bool _opened = false;

    auto decodeMembers(io::SequentialWriter* destination, codec::IProgress* progress = nullptr) -> VoidResult {
        IntegrityWriter aggregate(destination);
        SizeT position = 0;
        while (position < _bytes.size()) {
            if (position && std::all_of(_bytes.begin() + position, _bytes.end(), [](Byte b) { return b == 0; }))
                break;
            SizeT start = position;
            if (_bytes.size() - position < 10)
                return ErrorCode::UnexpectedEnd;
            const Byte* header = _bytes.data() + position;
            if (header[0] != 0x1F || header[1] != 0x8B || header[2] != 8 || (header[3] & 0xE0))
                return ErrorCode::NoArchive;
            Byte flags = header[3];
            position += 10;
            if (flags & 4) {
                if (_bytes.size() - position < 2)
                    return ErrorCode::UnexpectedEnd;
                SizeT length = GetUi16(_bytes.data() + position);
                position += 2;
                if (length > _bytes.size() - position)
                    return ErrorCode::UnexpectedEnd;
                position += length;
            }
            for (Byte flag : {Byte(8), Byte(16)})
                if (flags & flag) {
                    auto end = std::find(_bytes.begin() + position, _bytes.end(), Byte(0));
                    if (end == _bytes.end())
                        return ErrorCode::UnexpectedEnd;
                    if (flag == 8 && start == 0)
                        _name.assign(reinterpret_cast<const char*>(_bytes.data() + position),
                                     (SizeT)(end - _bytes.begin()) - position);
                    position = (SizeT)(end - _bytes.begin()) + 1;
                }
            if (flags & 2) {
                if (_bytes.size() - position < 2)
                    return ErrorCode::UnexpectedEnd;
                if ((CrcCalc(_bytes.data() + start, position - start) & 65535) != GetUi16(_bytes.data() + position))
                    return ErrorCode::CRCError;
                position += 2;
            }
            auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
            if (!decoder)
                return ErrorCode::Unsupported;
            io::MemoryReader input(_bytes.data() + position, _bytes.size() - position);
            IntegrityWriter member(&aggregate);
            Z7_TRY(decoder->code(input, member, {}, {}, progress));
            auto processed = decoder->processedInputSize();
            if (!processed || !processed.value() || processed.value() > _bytes.size() - position)
                return ErrorCode::DataError;
            position += (SizeT)processed.value();
            if (_bytes.size() - position < 8)
                return ErrorCode::UnexpectedEnd;
            if (member.crc() != GetUi32(_bytes.data() + position) ||
                (UInt32)member.size() != GetUi32(_bytes.data() + position + 4))
                return ErrorCode::CRCError;
            position += 8;
        }
        _unpackSize = aggregate.size();
        _crc = aggregate.crc();
        return {};
    }

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names[i] == "defaultName")
                if (auto value = std::get_if<std::string>(&values[i]))
                    _defaultName = *value;
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        auto length = stream->size();
        if (!length || length.value() < 20 || length.value() > SIZE_MAX)
            return ErrorCode::NoArchive;
        _bytes.resize((SizeT)length.value());
        auto result = stream->readAt(0, _bytes.data(), _bytes.size());
        if (!result || result.value() != _bytes.size())
            return ErrorCode::ReadError;
        Z7_TRY(decodeMembers(nullptr));
        _opened = true;
        return {};
    }
    auto close() -> void override {
        _bytes.clear();
        _opened = false;
        _name.clear();
        _unpackSize = 0;
    }
    auto numItems() const -> UInt32 override { return _opened ? 1 : 0; }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index || !_opened)
            return ErrorCode::InvalidArg;
        ArchiveItem item;
        item.name = _name.empty() ? _defaultName : _name;
        item.rawName = _name;
        item.size = _unpackSize;
        item.packedSize = _bytes.size();
        item.crc = _crc;
        return item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && (!indices || indices[0])))
            return ErrorCode::InvalidArg;
        if (!count)
            return {};
        std::unique_ptr<io::SequentialWriter> output;
        if (!testMode) {
            if (!callback)
                return ErrorCode::InvalidArg;
            Z7_TRY(callback->getStream(0, &output, 0));
        }
        Z7_TRY(decodeMembers(output.get(), callback));
        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};

static struct GzReg {
    GzReg() {
        RegisterReadOnlyHandler("GZip", {"gz", "gzip", "tgz", "tpz"}, {0x1F, 0x8B}, 0, 0,
                                [] { return std::make_unique<GzReader>(); });
    }
} g_gzReg;
} // namespace
} // namespace lib7z::archive
