// Shared virtual-image extraction with exact physical reads and zero extents.
#ifndef LIB7Z_IMAGE_READER_H
#define LIB7Z_IMAGE_READER_H
#include "HandlerUtil.h"

#include <algorithm>

namespace lib7z::archive {
class ImageReader : public ArchiveReader {
  protected:
    struct Extent {
        UInt64 position, length;
        bool zero = false;
        const Byte* memory = nullptr;
    };
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _physical = 0, _virtual = 0;
    bool _opened = false;
    std::string _name = "disk";
    virtual auto extent(UInt64 offset) -> Result<Extent> = 0;
    auto start(std::unique_ptr<io::RandomAccessReader> stream) -> VoidResult {
        close();
        _stream = std::move(stream);
        auto length = _stream->size();
        if (!length)
            return length.error();
        _physical = length.value();
        if (_physical > INT64_MAX)
            return ErrorCode::Unsupported;
        return {};
    }
    auto read(UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > _physical || size > _physical - offset)
            return ErrorCode::UnexpectedEnd;
        SizeT done = 0;
        while (done < size) {
            auto result = _stream->readAt(offset + done, bytes + done, size - done);
            if (!result)
                return result.error();
            if (!result.value() || result.value() > size - done)
                return ErrorCode::UnexpectedEnd;
            done += result.value();
        }
        return {};
    }
    auto readVirtual(UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > _virtual || size > _virtual - offset)
            return ErrorCode::DataError;
        SizeT done = 0;
        while (done < size) {
            auto mapped = extent(offset + done);
            if (!mapped)
                return mapped.error();
            auto value = mapped.value();
            if (!value.length)
                return ErrorCode::DataError;
            SizeT count = (SizeT)std::min<UInt64>(size - done, value.length);
            if (value.zero)
                std::memset(bytes + done, 0, count);
            else if (value.memory)
                std::copy_n(value.memory, count, bytes + done);
            else
                Z7_TRY(read(value.position, bytes + done, count));
            done += count;
        }
        return {};
    }
    auto finish() -> VoidResult {
        if (!_virtual || _virtual > INT64_MAX)
            return ErrorCode::DataError;
        _opened = true;
        return {};
    }

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names && names[i] == "defaultName") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value)
                    return ErrorCode::InvalidArg;
                _name = *value;
            }
        return {};
    }
    auto close() -> void override {
        _stream.reset();
        _physical = _virtual = 0;
        _opened = false;
    }
    auto numItems() const -> UInt32 override { return _opened ? 1 : 0; }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (!_opened || index)
            return ErrorCode::InvalidArg;
        ArchiveItem item;
        item.name = _name + ".mbr";
        item.size = _virtual;
        item.packedSize = _physical;
        return item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened)
            return ErrorCode::InvalidArg;
        if (count == UINT32_MAX)
            count = 1;
        else if (count && (!indices || count != 1 || indices[0]))
            return ErrorCode::InvalidArg;
        if (!count)
            return {};
        std::unique_ptr<io::SequentialWriter> output;
        if (!testMode) {
            if (!callback)
                return ErrorCode::InvalidArg;
            Z7_TRY(callback->getStream(0, &output, 0));
        }
        UInt64 offset = 0;
        Byte buffer[65536];
        while (offset < _virtual) {
            SizeT size = (SizeT)std::min<UInt64>(_virtual - offset, sizeof(buffer));
            Z7_TRY(readVirtual(offset, buffer, size));
            if (output)
                Z7_TRY(output->writeExact(buffer, size));
            offset += size;
        }
        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};
} // namespace lib7z::archive
#endif
