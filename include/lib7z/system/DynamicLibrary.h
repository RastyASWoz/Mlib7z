// lib7z/system/DynamicLibrary.h — Dynamic library loading
// Replaces: CPP/Windows/DLL.h (CLibrary)
// Cross-platform wrapper: LoadLibrary/dlopen

#ifndef LIB7Z_SYSTEM_DYNAMICLIBRARY_H
#define LIB7Z_SYSTEM_DYNAMICLIBRARY_H

#include "lib7z/types.h"

#include <memory>
#include <string>

namespace lib7z::system {

// RAII wrapper around dynamically loaded libraries (DLL/SO/DYLIB).
class DynamicLibrary {
    struct Impl;
    std::unique_ptr<Impl> _impl;

  public:
    DynamicLibrary();
    ~DynamicLibrary();

    // Non-copyable, movable
    DynamicLibrary(const DynamicLibrary&) = delete;
    DynamicLibrary& operator=(const DynamicLibrary&) = delete;
    DynamicLibrary(DynamicLibrary&&) noexcept = default;
    DynamicLibrary& operator=(DynamicLibrary&&) noexcept = default;

    // Load a library from path. Returns error on failure.
    auto load(const char* path) -> VoidResult;

    // Unload the library. Called automatically on destruction.
    auto unload() -> VoidResult;

    // Get a function pointer by name. Returns nullptr if not found.
    template <typename Func>
    auto getFunc(const char* name) const -> Func* {
        return reinterpret_cast<Func*>(getSymbol(name));
    }

    // Check if a library is currently loaded
    auto isLoaded() const -> bool;

  private:
    auto getSymbol(const char* name) const -> void*;
};

} // namespace lib7z::system

#endif // LIB7Z_SYSTEM_DYNAMICLIBRARY_H
