// Crc64.cpp — CRC64 hash implementation
// Wraps C/XzCrc64.h

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "XzCrc64.h"

#include <cstring>

namespace lib7z::codec {
namespace {

class Crc64Hasher : public IHasher {
    UInt64 _crc;

    static void ensureTable() {
        static bool done = (Crc64GenerateTable(), true);
        (void)done;
    }

  public:
    Crc64Hasher() : _crc(CRC64_INIT_VAL) { ensureTable(); }

    auto init() -> void override { _crc = CRC64_INIT_VAL; }

    auto update(const Byte* data, SizeT size) -> void override { _crc = Crc64Update(_crc, data, size); }

    auto finalize(Byte* digest) -> void override {
        UInt64 val = CRC64_GET_DIGEST(_crc);
        std::memcpy(digest, &val, sizeof(val));
    }

    auto digestSize() const -> SizeT override { return 8; }
};

} // anonymous namespace

static struct Crc64Reg {
    Crc64Reg() {
        core::HashRegistry::instance().add(core::HashInfo{0x204, "CRC64", 8}, []() -> std::unique_ptr<IHasher> {
            return std::make_unique<Crc64Hasher>();
        });
    }
} g_crc64Reg;

} // namespace lib7z::codec
