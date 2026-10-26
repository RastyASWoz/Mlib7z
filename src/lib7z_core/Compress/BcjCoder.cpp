// BcjCoder.cpp — x86 BCJ (Branch/Call/Jump) filter
// Replaces: CPP/7zip/Compress/BcjCoder.cpp
// Method ID: 0x3030103

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Bra.h"

namespace lib7z::codec {
namespace {

class BcjFilter : public IFilter {
    UInt32 _state;
    UInt32 _pc;
    bool _encode; // true = encode, false = decode

  public:
    explicit BcjFilter(bool encode) : _state(Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL), _pc(0), _encode(encode) {}

    auto init() -> VoidResult override {
        _state = Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL;
        _pc = 0;
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        if (size < 5)
            return UInt32(0); // need at least 5 bytes
        Byte* end;
        if (_encode)
            end = Z7_BRANCH_CONV_ST_ENC(X86)(data, size, _pc, &_state);
        else
            end = Z7_BRANCH_CONV_ST_DEC(X86)(data, size, _pc, &_state);
        UInt32 processed = (UInt32)(end - data);
        _pc += processed;
        return processed;
    }
};

} // anonymous namespace

// Register both decode and encode filters
static struct BcjReg {
    BcjReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x3030103, "BCJ", 1, 1, true, true, true}, nullptr, nullptr,
            []() -> std::unique_ptr<IFilter> { return std::make_unique<BcjFilter>(false); });
    }
} g_bcjReg;

} // namespace lib7z::codec
