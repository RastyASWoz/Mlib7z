#include "lib7z/core/CodecRegistry.h"

#include "../LegacyStream.h"
namespace lib7z::archive {
namespace {
class ZReader : public single::Reader {
    auto parse() -> VoidResult override {
        Byte header[3];
        Z7_TRY(read(0, header, 3));
        if (header[0] != 0x1F || header[1] != 0x9D || (header[2] & 0x60) || (header[2] & 31) < 9 ||
            (header[2] & 31) > 16)
            return ErrorCode::NoArchive;
        unixarc::Member member;
        member.item.name = _defaultName;
        member.item.packedSize = _size;
        _members.push_back(std::move(member));
        return {};
    }
    auto decode(IArchiveExtractCallback* callback) -> Result<std::vector<Byte>> override {
        std::vector<Byte> bytes((SizeT)_size);
        Z7_TRY(read(0, bytes.data(), bytes.size()));
        auto decoder = core::CodecRegistry::instance().createDecoder(0x40201);
        if (!decoder)
            return ErrorCode::Unsupported;
        io::MemoryReader input(bytes);
        io::MemoryWriter output;
        Z7_TRY(decoder->code(input, output, bytes.size(), {}, callback));
        return std::move(output.buffer());
    }
};
struct Register {
    Register() {
        RegisterReadOnlyHandler("Z", {"z", "taz"}, {0x1F, 0x9D}, 0, 0, [] { return std::make_unique<ZReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
