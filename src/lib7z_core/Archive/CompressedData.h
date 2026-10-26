#ifndef LIB7Z_COMPRESSED_DATA_H
#define LIB7Z_COMPRESSED_DATA_H
#include "lib7z/core/CodecRegistry.h"

#include "CpuArch.h"
#include "LegacyStream.h"
namespace lib7z::archive::packed {
class Sink : public io::SequentialWriter {
    SizeT _limit;

  public:
    std::vector<Byte> bytes;
    explicit Sink(SizeT limit) : _limit(limit) {}
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        if (size > _limit - bytes.size())
            return ErrorCode::DataError;
        bytes.insert(bytes.end(), data, data + size);
        return size;
    }
};
inline auto zlib(const Byte* data, SizeT size, UInt64 expected) -> Result<std::vector<Byte>> {
    if (size < 6 || (data[0] & 15) != 8 || (data[0] >> 4) > 7 || ((UInt32(data[0]) << 8) | data[1]) % 31 ||
        (data[1] & 32))
        return ErrorCode::DataError;
    if (size > single::kLimit || expected > single::kLimit)
        return ErrorCode::Unsupported;
    auto decoder = core::CodecRegistry::instance().createDecoder(0x40108);
    if (!decoder)
        return ErrorCode::Unsupported;
    io::MemoryReader input(data + 2, size - 6);
    Sink output((SizeT)expected);
    Z7_TRY(decoder->code(input, output, size - 6, expected, nullptr));
    auto used = decoder->processedInputSize();
    if (!used || used.value() != size - 6 || output.bytes.size() != expected)
        return ErrorCode::DataError;
    UInt32 a = 1, b = 0;
    for (Byte value : output.bytes) {
        a = (a + value) % 65521;
        b = (b + a) % 65521;
    }
    if ((b << 16 | a) != GetBe32(data + size - 4))
        return ErrorCode::CRCError;
    return std::move(output.bytes);
}
inline auto hash(const std::string& method, const Byte* data, SizeT size) -> Result<std::vector<Byte>> {
    auto hash = core::HashRegistry::instance().createHasher(method);
    if (!hash)
        return ErrorCode::Unsupported;
    hash->init();
    hash->update(data, size);
    std::vector<Byte> bytes(hash->digestSize());
    hash->finalize(bytes.data());
    return bytes;
}
inline std::string hex(const std::vector<Byte>& data) {
    const char* digits = "0123456789abcdef";
    std::string result;
    for (Byte value : data) {
        result += digits[value >> 4];
        result += digits[value & 15];
    }
    return result;
}
} // namespace lib7z::archive::packed
#endif
