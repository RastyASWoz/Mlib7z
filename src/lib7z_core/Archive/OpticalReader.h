// Shared exact physical reads and extent extraction for optical filesystems.
#ifndef LIB7Z_OPTICAL_READER_H
#define LIB7Z_OPTICAL_READER_H
#include "HandlerUtil.h"

#include <algorithm>
namespace lib7z::archive {
struct OpticalExtent {
    UInt64 offset, length;
    bool zero = false;
    std::shared_ptr<const std::vector<Byte>> memory = {};
};
struct OpticalFile {
    ArchiveItem item;
    std::vector<OpticalExtent> extents;
};
class OpticalReader : public ArchiveReader {
  protected:
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _physical = 0, _limit = 0;
    bool _opened = false;
    std::vector<OpticalFile> _files;
    auto start(std::unique_ptr<io::RandomAccessReader> stream) -> VoidResult {
        close();
        if (!stream)
            return ErrorCode::InvalidArg;
        _stream = std::move(stream);
        auto size = _stream->size();
        if (!size) {
            close();
            return size.error();
        }
        _physical = _limit = size.value();
        if (_physical > INT64_MAX) {
            close();
            return ErrorCode::Unsupported;
        }
        return {};
    }
    auto read(UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > _limit || size > _limit - offset)
            return ErrorCode::UnexpectedEnd;
        SizeT done = 0;
        while (done < size) {
            auto value = _stream->readAt(offset + done, bytes + done, size - done);
            if (!value)
                return value.error();
            if (!value.value() || value.value() > size - done)
                return ErrorCode::UnexpectedEnd;
            done += value.value();
        }
        return {};
    }
    auto addExtent(OpticalFile& file, UInt64 offset, UInt64 length, bool zero = false) -> VoidResult {
        if (!zero && (offset > _limit || length > _limit - offset))
            return ErrorCode::UnexpectedEnd;
        if (file.extents.size() >= 1048576)
            return ErrorCode::Unsupported;
        if (length)
            file.extents.push_back({offset, length, zero});
        return {};
    }
    auto content(const OpticalFile& file, UInt64 offset, Byte* bytes, SizeT size) -> VoidResult {
        if (offset > file.item.size || size > file.item.size - offset)
            return ErrorCode::DataError;
        SizeT done = 0;
        UInt64 logical = 0;
        for (const auto& extent : file.extents) {
            if (offset >= logical + extent.length) {
                logical += extent.length;
                continue;
            }
            UInt64 within = offset - logical;
            SizeT count = (SizeT)std::min<UInt64>(size - done, extent.length - within);
            if (extent.memory)
                std::memcpy(bytes + done, extent.memory->data() + (SizeT)within, count);
            else if (extent.zero)
                std::memset(bytes + done, 0, count);
            else
                Z7_TRY(read(extent.offset + within, bytes + done, count));
            done += count;
            offset += count;
            logical += extent.length;
            if (done == size)
                return {};
        }
        return size ? VoidResult(ErrorCode::DataError) : VoidResult();
    }
    auto addMemory(OpticalFile& file, std::vector<Byte> bytes) -> VoidResult {
        if (file.extents.size() >= 1048576)
            return ErrorCode::Unsupported;
        if (!bytes.empty()) {
            auto memory = std::make_shared<const std::vector<Byte>>(std::move(bytes));
            file.extents.push_back({0, memory->size(), false, std::move(memory)});
        }
        return {};
    }
    auto bytes(const OpticalFile& file, UInt64 maximum) -> Result<std::vector<Byte>> {
        if (file.item.size > maximum)
            return ErrorCode::Unsupported;
        std::vector<Byte> data((SizeT)file.item.size);
        Z7_TRY(content(file, 0, data.data(), data.size()));
        return data;
    }
    auto position(const OpticalFile& file, UInt64 offset) -> Result<UInt64> {
        for (const auto& extent : file.extents) {
            if (offset < extent.length) {
                if (extent.zero || extent.memory)
                    return ErrorCode::DataError;
                return extent.offset + offset;
            }
            offset -= extent.length;
        }
        return ErrorCode::DataError;
    }

  public:
    auto close() -> void override {
        _stream.reset();
        _files.clear();
        _opened = false;
        _physical = _limit = 0;
    }
    auto numItems() const -> UInt32 override { return (UInt32)_files.size(); }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (!_opened || index >= _files.size())
            return ErrorCode::InvalidArg;
        return _files[index].item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback))
            return ErrorCode::InvalidArg;
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_files.size();
        Byte buffer[65536];
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            if (index >= _files.size())
                return ErrorCode::InvalidArg;
            const auto& file = _files[index];
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode)
                Z7_TRY(callback->getStream(index, &output, 0));
            if (!file.item.isDir) {
                UInt64 offset = 0;
                while (offset < file.item.size) {
                    SizeT size = (SizeT)std::min<UInt64>(sizeof(buffer), file.item.size - offset);
                    Z7_TRY(content(file, offset, buffer, size));
                    if (output)
                        Z7_TRY(output->writeExact(buffer, size));
                    offset += size;
                }
            }
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
} // namespace lib7z::archive
#endif
