// Crc32.cpp — CRC32 hash implementation
// Wraps C/7zCrc.h

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "7zCrc.h"

namespace lib7z::codec {
namespace {

class Crc32Hasher : public IHasher {
    UInt32 _crc;
    bool _tableReady;

    static void ensureTable() {
        static bool done = (CrcGenerateTable(), true);
        (void)done;
    }

  public:
    Crc32Hasher() : _crc(CRC_INIT_VAL), _tableReady(false) { ensureTable(); }

    auto init() -> void override { _crc = CRC_INIT_VAL; }

    auto update(const Byte* data, SizeT size) -> void override { _crc = CrcUpdate(_crc, data, size); }

    auto finalize(Byte* digest) -> void override {
        UInt32 val = CRC_GET_DIGEST(_crc);
        std::memcpy(digest, &val, sizeof(val));
    }

    auto digestSize() const -> SizeT override { return 4; }
};

} // anonymous namespace

static struct Crc32Reg {
    Crc32Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x201, "CRC32", 4}, []() -> std::unique_ptr<IHasher> {
            return std::make_unique<Crc32Hasher>();
        });
    }
} g_crc32Reg;

} // namespace lib7z::codec
