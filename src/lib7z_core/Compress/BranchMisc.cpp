// BranchMisc.cpp — Non-x86 branch filters (ARM, ARMT, PPC, SPARC, IA64, ARM64, RISCV)
// Replaces: CPP/7zip/Compress/BranchMisc.cpp

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Bra.h"

namespace lib7z::codec {
namespace {

// Simple branch filter (stateless, alignment-based)
// These use z7_BranchConv_XXX_Dec/Enc which are NOT stateful (no UInt32* state param)
template <auto DecFn, auto EncFn, UInt32 Alignment, UInt32 LookAhead>
class SimpleBranchFilter : public IFilter {
    UInt32 _pc;
    bool _encode;

  public:
    explicit SimpleBranchFilter(bool encode) : _pc(0), _encode(encode) {}

    auto init() -> VoidResult override {
        _pc = 0;
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        UInt32 minSize = Alignment + LookAhead;
        if (size < minSize)
            return UInt32(0);
        Byte* end = _encode ? EncFn(data, size, _pc) : DecFn(data, size, _pc);
        UInt32 processed = (UInt32)(end - data);
        _pc += processed;
        return processed;
    }
};

// Type alias using decltype with the actual function pointer types
// ARM64: alignment 4, lookahead 0
using Arm64Filter =
    SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_ARM64), Z7_BRANCH_CONV_ENC_2(BranchConv_ARM64), 4, 0>;

using ArmFilter = SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_ARM), Z7_BRANCH_CONV_ENC_2(BranchConv_ARM), 4, 0>;

using ArmTFilter =
    SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_ARMT), Z7_BRANCH_CONV_ENC_2(BranchConv_ARMT), 2, 2>;

using PpcFilter = SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_PPC), Z7_BRANCH_CONV_ENC_2(BranchConv_PPC), 4, 0>;

using SparcFilter =
    SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_SPARC), Z7_BRANCH_CONV_ENC_2(BranchConv_SPARC), 4, 0>;

using IA64Filter =
    SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_IA64), Z7_BRANCH_CONV_ENC_2(BranchConv_IA64), 16, 0>;

using RiscvFilter =
    SimpleBranchFilter<Z7_BRANCH_CONV_DEC_2(BranchConv_RISCV), Z7_BRANCH_CONV_ENC_2(BranchConv_RISCV), 2, 6>;

} // anonymous namespace

#define REGISTER_BRANCH(id, name, Type)                                                      \
    static struct Reg_##name {                                                               \
        Reg_##name() {                                                                       \
            core::CodecRegistry::instance().add(                                             \
                core::CodecInfo{id, #name, 1, 1, true, true, true}, nullptr, nullptr,        \
                []() -> std::unique_ptr<IFilter> { return std::make_unique<Type>(false); }); \
        }                                                                                    \
    } g_reg_##name;

REGISTER_BRANCH(0x3030501, ARM, ArmFilter)
REGISTER_BRANCH(0x3030701, ARMT, ArmTFilter)
REGISTER_BRANCH(0x3030205, PPC, PpcFilter)
REGISTER_BRANCH(0x3030805, SPARC, SparcFilter)
REGISTER_BRANCH(0x3030401, IA64, IA64Filter)
REGISTER_BRANCH(0x0A, ARM64, Arm64Filter)
REGISTER_BRANCH(0x0B, RISCV, RiscvFilter)

} // namespace lib7z::codec
