// Bounded single-stream archive lifecycle and callback input, used by Z.
#ifndef LIB7Z_LEGACY_STREAM_H
#define LIB7Z_LEGACY_STREAM_H
#include "UnixArchive.h"
namespace lib7z::archive::single {
constexpr SizeT kLimit = 256u << 20;
class Reader : public unixarc::Reader {
  protected:
    std::string _defaultName = "file";
    virtual auto parse() -> VoidResult = 0;
    virtual auto decode(IArchiveExtractCallback*) -> Result<std::vector<Byte>> = 0;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        if (count && (!names || !values))
            return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < count; ++i)
            if (names[i] == "defaultName") {
                auto name = std::get_if<std::string>(&values[i]);
                if (!name || name->empty())
                    return ErrorCode::InvalidArg;
                _defaultName = *name;
            }
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> input, const UInt64*, IArchiveOpenCallback*)
        -> VoidResult override {
        Z7_TRY(start(std::move(input)));
        auto result = _size > kLimit ? VoidResult(ErrorCode::Unsupported) : parse();
        if (!result)
            close();
        else
            _opened = true;
        return result;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened || (count != UINT32_MAX && count && !indices) || (!testMode && !callback))
            return ErrorCode::InvalidArg;
        if (count == UINT32_MAX)
            count = 1;
        else
            for (UInt32 i = 0; i < count; ++i)
                if (indices[i])
                    return ErrorCode::InvalidArg;
        if (!count)
            return {};
        if (callback && !callback->onProgress(nullptr, nullptr))
            return ErrorCode::ProgressAbort;
        auto bytes = decode(callback);
        if (!bytes)
            return bytes.error();
        for (UInt32 i = 0; i < count; ++i) {
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                Z7_TRY(callback->getStream(0, &output, 0));
                if (output)
                    Z7_TRY(output->writeExact(bytes.value().data(), bytes.value().size()));
            }
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct Input {
    std::string name = "file";
    std::optional<FileTime> mtime;
    std::vector<Byte> bytes;
};
inline auto collect(UInt32 count, IArchiveUpdateCallback* callback) -> Result<Input> {
    if (count != 1 || !callback)
        return ErrorCode::InvalidArg;
    Int32 data = 1, props = 1;
    UInt32 old = UINT32_MAX;
    Z7_TRY(callback->getUpdateItemInfo(0, &data, &props, &old));
    if (!data)
        return ErrorCode::Unsupported;
    Input value;
    auto name = callback->getArchiveName(0, &value.name);
    if (!name && name.error() != ErrorCode::NotImplemented)
        return name.error();
    FileTime stamp{};
    auto time = callback->getArchiveMTime(0, &stamp);
    if (time)
        value.mtime = stamp;
    else if (time.error() != ErrorCode::NotImplemented)
        return time.error();
    std::unique_ptr<io::SequentialReader> source;
    Z7_TRY(callback->getStream(0, &source));
    if (!source)
        return ErrorCode::InvalidArg;
    Byte bytes[65536];
    for (;;) {
        auto size = source->read(bytes, sizeof(bytes));
        if (!size)
            return size.error();
        if (!size.value())
            break;
        if (size.value() > sizeof(bytes) || size.value() > kLimit - value.bytes.size())
            return ErrorCode::Unsupported;
        value.bytes.insert(value.bytes.end(), bytes, bytes + size.value());
        UInt64 input = value.bytes.size();
        if (!callback->onProgress(&input, nullptr))
            return ErrorCode::ProgressAbort;
    }
    return value;
}
} // namespace lib7z::archive::single
#endif
