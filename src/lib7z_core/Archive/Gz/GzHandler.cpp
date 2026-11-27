// GzHandler.cpp — Gzip handler (.gz, .tgz)
// Replaces: CPP/7zip/Archive/GzHandler.cpp
// Now uses DeflateDecoder + CRC32 verification

#include "../HandlerUtil.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/SubStream.h"
#include "C/CpuArch.h"
#include <algorithm>
#include <cstring>

namespace lib7z::archive {
namespace {

class GzipInput : public io::SequentialReader {
    io::RandomAccessReader& _stream;
    UInt64 _size;
    UInt64 _position = 0;
    Byte _buffer[65536];
    UInt64 _bufferOffset = 0;
    SizeT _bufferSize = 0;

public:
    GzipInput(io::RandomAccessReader& stream, UInt64 size) : _stream(stream), _size(size) {}

    auto position() const -> UInt64 { return _position; }
    void setPosition(UInt64 position) { _position = position; }

    auto read(Byte* data, SizeT size) -> Result<SizeT> override {
        if (!size || _position == _size) return SizeT{0};
        // Decoder-sized requests bypass the metadata cache, even when a header
        // read left a cached suffix. Random access also makes trailer rewind exact.
        if (size >= 65536) {
            const SizeT count = static_cast<SizeT>(std::min<UInt64>(size, _size - _position));
            auto result = _stream.readAt(_position, data, count);
            if (!result) return result.error();
            _position += result.value();
            return result.value();
        }
        if (_position < _bufferOffset || _position - _bufferOffset >= _bufferSize) {
            UInt64 offset = _position - _position % sizeof(_buffer);
            SizeT count = (SizeT)std::min<UInt64>(sizeof(_buffer), _size - offset);
            io::SubReader block(_stream, offset, count);
            Z7_TRY(block.readExact(_buffer, count));
            _bufferOffset = offset;
            _bufferSize = count;
        }
        SizeT offset = (SizeT)(_position - _bufferOffset);
        SizeT count = std::min(size, _bufferSize - offset);
        std::memcpy(data, _buffer + offset, count);
        _position += count;
        return count;
    }
};

auto readOptionalFields(GzipInput& input, const Byte (&header)[10], std::string* name) -> VoidResult {
    static const bool crcInitialized = [] { CrcGenerateTable(); return true; }();
    (void)crcInitialized;
    Byte flags = header[3];
    UInt32 crc = CrcUpdate(CRC_INIT_VAL, header, sizeof(header));
    Byte buffer[4096];
    if (flags & 4) {
        Z7_TRY(input.readExact(buffer, 2));
        crc = CrcUpdate(crc, buffer, 2);
        SizeT remaining = GetUi16(buffer);
        while (remaining) {
            SizeT count = std::min(remaining, sizeof(buffer));
            Z7_TRY(input.readExact(buffer, count));
            crc = CrcUpdate(crc, buffer, count);
            remaining -= count;
        }
    }
    for (Byte flag : {Byte(8), Byte(16)}) {
        if (!(flags & flag)) continue;
        for (;;) {
            auto result = input.read(buffer, sizeof(buffer));
            if (!result) return result.error();
            if (!result.value()) return ErrorCode::UnexpectedEnd;
            Byte* end = buffer + result.value();
            Byte* terminator = std::find(buffer, end, Byte(0));
            SizeT length = (SizeT)(terminator - buffer);
            if (flag == 8 && name) name->append(reinterpret_cast<const char*>(buffer), length);
            if (terminator != end) {
                crc = CrcUpdate(crc, buffer, length + 1);
                input.setPosition(input.position() - (end - terminator - 1));
                break;
            }
            crc = CrcUpdate(crc, buffer, length);
        }
    }
    if (flags & 2) {
        Z7_TRY(input.readExact(buffer, 2));
        if ((CRC_GET_DIGEST(crc) & 65535) != GetUi16(buffer)) return ErrorCode::CRCError;
    }
    return {};
}

class GzReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _packSize = 0;
    UInt64 _unpackSize = 0;
    UInt32 _crc = 0;
    std::string _name, _defaultName = "file";
    bool _opened = false;

    auto decodeMembers(io::SequentialWriter* destination, std::string* name, codec::IProgress* progress) -> VoidResult {
        UInt64 totalSize = 0;
        UInt32 lastCrc = 0;
        auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
        if (!decoder) return ErrorCode::Unsupported;
        GzipInput input(*_stream, _packSize);
        while (input.position() < _packSize) {
            UInt64 position = input.position();
            UInt64 remaining = _packSize - position;
            Byte header[10];
            SizeT count = (SizeT)std::min<UInt64>(sizeof(header), remaining);
            Z7_TRY(input.readExact(header, count));
            if (position && header[0] == 0) {
                auto invalidPadding = remaining < sizeof(header) ? ErrorCode::UnexpectedEnd : ErrorCode::NoArchive;
                if (std::any_of(header, header + count, [](Byte b) { return b != 0; })) return invalidPadding;
                Byte padding[4096];
                for (;;) {
                    if (progress && !progress->onProgress(nullptr, nullptr)) return ErrorCode::ProgressAbort;
                    auto result = input.read(padding, sizeof(padding));
                    if (!result) return result.error();
                    if (!result.value()) break;
                    if (std::any_of(padding, padding + result.value(), [](Byte b) { return b != 0; }))
                        return invalidPadding;
                }
                break;
            }
            if (count < sizeof(header)) return ErrorCode::UnexpectedEnd;
            if (header[0] != 0x1F || header[1] != 0x8B || header[2] != 8 || (header[3] & 0xE0)) return ErrorCode::NoArchive;
            Z7_TRY(readOptionalFields(input, header, position ? nullptr : name));
            UInt64 dataOffset = input.position();
            IntegrityWriter member(destination);
            Z7_TRY(decoder->code(input, member, _packSize - dataOffset, {}, progress));
            auto processed = decoder->processedInputSize();
            if (!processed || !processed.value() || processed.value() > _packSize - dataOffset)
                return ErrorCode::DataError;
            input.setPosition(dataOffset + processed.value());
            Byte trailer[8];
            Z7_TRY(input.readExact(trailer, sizeof(trailer)));
            if (member.crc() != GetUi32(trailer) || (UInt32)member.size() != GetUi32(trailer + 4))
                return ErrorCode::CRCError;
            totalSize += member.size();
            lastCrc = member.crc();
        }
        // Match the final-member CRC exposed by open(), without a second CRC pass.
        _unpackSize = totalSize; _crc = lastCrc;
        return {};
    }
public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i) if (names[i] == "defaultName")
            if (auto value = std::get_if<std::string>(&values[i])) _defaultName = *value;
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64*, IArchiveOpenCallback*) -> VoidResult override {
        close();
        auto length = stream->size();
        if (!length || length.value() < 20) return ErrorCode::NoArchive;
        _packSize = length.value();
        _stream = std::move(stream);
        auto readMetadata = [&]() -> VoidResult {
            GzipInput input(*_stream, _packSize);
            Byte header[10];
            Z7_TRY(input.readExact(header, sizeof(header)));
            if (header[0] != 0x1F || header[1] != 0x8B || header[2] != 8 || (header[3] & 0xE0))
                return ErrorCode::NoArchive;
            Z7_TRY(readOptionalFields(input, header, &_name));
            if (input.position() > _packSize - 8)
                return ErrorCode::UnexpectedEnd;
            // The final trailer is a quick estimate for multi-member streams
            // and streams with padding. Extraction validates every member.
            input.setPosition(_packSize - 8);
            Byte trailer[8];
            Z7_TRY(input.readExact(trailer, sizeof(trailer)));
            _crc = GetUi32(trailer);
            _unpackSize = GetUi32(trailer + 4);
            return {};
        };
        auto result = readMetadata();
        if (!result) {
            close();
            return result;
        }
        _opened = true;
        return {};
    }
    auto close() -> void override {
        _stream.reset();
        _name.clear();
        _packSize = _unpackSize = 0;
        _crc = 0;
        _opened = false;
    }
    auto numItems() const -> UInt32 override { return _opened ? 1 : 0; }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (index || !_opened) return ErrorCode::InvalidArg;
        ArchiveItem item; item.name = _name.empty() ? _defaultName : _name;
        item.rawName = _name;
        item.size = _unpackSize; item.packedSize = _packSize; item.crc = _crc;
        return item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback) -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && (!indices || indices[0]))) return ErrorCode::InvalidArg;
        if (!count) return {};
        std::unique_ptr<io::SequentialWriter> output;
        if (!testMode) { if (!callback) return ErrorCode::InvalidArg; Z7_TRY(callback->getStream(0, &output, 0)); }
        Z7_TRY(decodeMembers(output.get(), nullptr, callback));
        if (callback) Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};

static struct GzReg { GzReg() {
    RegisterReadOnlyHandler("GZip", {"gz","gzip","tgz","tpz"},
        {0x1F, 0x8B}, 0, 0, []{ return std::make_unique<GzReader>(); });
}} g_gzReg;
} // anon namespace
} // namespace lib7z::archive
