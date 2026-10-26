// lib7z_core — Phase 1 placeholder
// Validates the new type system headers compile correctly
#include "lib7z/error.h"
#include "lib7z/types.h"

// Static verification: ABI sizes match between lib7z and C layer
static_assert(sizeof(lib7z::Int32) == 4, "Int32 size");
static_assert(sizeof(lib7z::UInt32) == 4, "UInt32 size");
static_assert(sizeof(lib7z::Int64) == 8, "Int64 size");
static_assert(sizeof(lib7z::UInt64) == 8, "UInt64 size");
static_assert(sizeof(lib7z::Byte) == 1, "Byte size");

// Verify Result<T> compiles
inline bool checkResult() {
    lib7z::Result<int> ok(42);
    if (!ok.has_value())
        return false;
    if (ok.value() != 42)
        return false;
    lib7z::Result<int> err(lib7z::ErrorCode::Fail);
    if (err.has_value())
        return false;
    lib7z::VoidResult vOk;
    if (!vOk.has_value())
        return false;
    lib7z::VoidResult vErr(lib7z::ErrorCode::Fail);
    if (vErr.has_value())
        return false;
    return true;
}
