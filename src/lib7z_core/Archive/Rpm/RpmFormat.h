#ifndef LIB7Z_RPM_FORMAT_H
#define LIB7Z_RPM_FORMAT_H
#include "lib7z/core/CodecRegistry.h"

#include "../UnixArchive.h"
#include "CpuArch.h"

#include <map>
namespace lib7z::archive::rpmfmt {
inline auto digest(const std::string& method, const Byte* data, SizeT size, const Byte* extra = nullptr,
                   SizeT extraSize = 0) -> Result<std::vector<Byte>> {
    auto hash = core::HashRegistry::instance().createHasher(method);
    if (!hash)
        return ErrorCode::Unsupported;
    hash->init();
    hash->update(data, size);
    if (extraSize)
        hash->update(extra, extraSize);
    std::vector<Byte> bytes(hash->digestSize());
    hash->finalize(bytes.data());
    return bytes;
}
inline auto hex(const std::vector<Byte>& data) -> std::string {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (Byte b : data) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}
class Sink : public io::SequentialWriter {
    std::vector<Byte>& _bytes;

  public:
    explicit Sink(std::vector<Byte>& bytes) : _bytes(bytes) {}
    auto write(const Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (size > (256u << 20) - _bytes.size())
            return ErrorCode::Unsupported;
        _bytes.insert(_bytes.end(), bytes, bytes + size);
        return size;
    }
};
class Capture : public IArchiveExtractCallback {
  public:
    std::vector<Byte> bytes;
    auto getStream(UInt32, std::unique_ptr<io::SequentialWriter>* output, Int32) -> VoidResult override {
        *output = std::make_unique<Sink>(bytes);
        return {};
    }
};
struct Entry {
    UInt32 type, count, offset;
};
struct Header {
    std::vector<Byte> bytes;
    SizeT store = 0;
    std::map<UInt32, Entry> entries;
    auto parse() -> VoidResult {
        if (bytes.size() < 16 || GetBe32(bytes.data()) != 0x8EADE801 || GetBe32(bytes.data() + 4))
            return ErrorCode::DataError;
        UInt32 count = GetBe32(bytes.data() + 8), size = GetBe32(bytes.data() + 12);
        if (count > 1000000 || 16 + UInt64(count) * 16 + size != bytes.size())
            return ErrorCode::DataError;
        store = 16 + SizeT(count) * 16;
        UInt64 strings = 0;
        for (UInt32 i = 0; i < count; ++i) {
            const Byte* p = bytes.data() + 16 + SizeT(i) * 16;
            UInt32 tag = GetBe32(p);
            Entry value{GetBe32(p + 4), GetBe32(p + 12), GetBe32(p + 8)};
            if (value.type > 9 || value.offset > size || !entries.emplace(tag, value).second)
                return ErrorCode::DataError;
            UInt32 width = value.type == 3 ? 2 : value.type == 4 ? 4 : value.type == 5 ? 8 : 1;
            if (value.offset % width)
                return ErrorCode::DataError;
            if (value.type == 6 || value.type == 8 || value.type == 9) {
                if (value.type == 6 && value.count != 1)
                    return ErrorCode::DataError;
                if (value.count > 1000000 - strings)
                    return ErrorCode::Unsupported;
                strings += value.count;
                SizeT offset = store + value.offset;
                for (UInt32 s = 0; s < value.count; ++s) {
                    auto end = std::find(bytes.begin() + offset, bytes.end(), Byte(0));
                    if (end == bytes.end())
                        return ErrorCode::DataError;
                    offset = (SizeT)(end - bytes.begin()) + 1;
                }
            } else if (UInt64(value.count) * width > size - value.offset)
                return ErrorCode::DataError;
        }
        return {};
    }
    auto string(UInt32 tag) -> std::string {
        auto entry = entries.find(tag);
        if (entry == entries.end() || !entry->second.count ||
            (entry->second.type != 6 && entry->second.type != 8 && entry->second.type != 9))
            return {};
        return std::string(reinterpret_cast<const char*>(bytes.data() + store + entry->second.offset));
    }
    auto integer(UInt32 tag) -> std::optional<UInt64> {
        auto entry = entries.find(tag);
        if (entry == entries.end() || entry->second.count != 1)
            return {};
        auto& value = entry->second;
        const Byte* data = bytes.data() + store + value.offset;
        if (value.type == 4)
            return GetBe32(data);
        if (value.type == 5)
            return GetBe64(data);
        return {};
    }
};
class Builder {
    struct Value {
        UInt32 type, count;
        std::vector<Byte> bytes;
    };
    std::map<UInt32, Value> _values;
    UInt32 _region;

  public:
    explicit Builder(UInt32 region) : _region(region) {}
    void binary(UInt32 tag, std::vector<Byte> bytes) {
        UInt32 count = (UInt32)bytes.size();
        _values[tag] = {7, count, std::move(bytes)};
    }
    void strings(UInt32 tag, const std::vector<std::string>& values, UInt32 type = 8) {
        std::vector<Byte> bytes;
        for (const auto& value : values) {
            bytes.insert(bytes.end(), value.begin(), value.end());
            bytes.push_back(0);
        }
        _values[tag] = {type, (UInt32)values.size(), std::move(bytes)};
    }
    void string(UInt32 tag, const std::string& value, UInt32 type = 6) { strings(tag, {value}, type); }
    void numbers(UInt32 tag, const std::vector<UInt32>& values, bool shortType = false) {
        std::vector<Byte> bytes;
        for (UInt32 value : values) {
            if (!shortType) {
                SizeT offset = bytes.size();
                bytes.resize(offset + 4);
                SetBe32(bytes.data() + offset, value);
            } else {
                bytes.push_back((Byte)(value >> 8));
                bytes.push_back((Byte)value);
            }
        }
        _values[tag] = {shortType ? 3u : 4u, (UInt32)values.size(), std::move(bytes)};
    }
    void integer(UInt32 tag, UInt32 value) { numbers(tag, {value}); }
    auto build() -> std::vector<Byte> {
        UInt32 count = (UInt32)_values.size() + 1;
        std::vector<Byte> index(SizeT(count) * 16), store;
        SizeT i = 1;
        for (const auto& pair : _values) {
            UInt32 alignment = pair.second.type == 3 ? 2 : pair.second.type == 4 ? 4 : 1;
            while (store.size() % alignment)
                store.push_back(0);
            Byte* entry = index.data() + i++ * 16;
            SetBe32(entry, pair.first);
            SetBe32(entry + 4, pair.second.type);
            SetBe32(entry + 8, (UInt32)store.size());
            SetBe32(entry + 12, pair.second.count);
            store.insert(store.end(), pair.second.bytes.begin(), pair.second.bytes.end());
        }
        SetBe32(index.data(), _region);
        SetBe32(index.data() + 4, 7);
        SetBe32(index.data() + 8, (UInt32)store.size());
        SetBe32(index.data() + 12, 16);
        SizeT end = store.size();
        store.resize(end + 16);
        SetBe32(store.data() + end, _region);
        SetBe32(store.data() + end + 4, 7);
        SetBe32(store.data() + end + 8, 0u - count * 16);
        SetBe32(store.data() + end + 12, 16);
        std::vector<Byte> output(16);
        SetBe32(output.data(), 0x8EADE801);
        SetBe32(output.data() + 8, count);
        SetBe32(output.data() + 12, (UInt32)store.size());
        output.insert(output.end(), index.begin(), index.end());
        output.insert(output.end(), store.begin(), store.end());
        return output;
    }
};
} // namespace lib7z::archive::rpmfmt
#endif
