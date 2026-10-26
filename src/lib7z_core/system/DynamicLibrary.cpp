// DynamicLibrary.cpp — Platform-specific library loading
// Win32: LoadLibrary / GetProcAddress / FreeLibrary
// POSIX: dlopen / dlsym / dlclose

#include "lib7z/system/DynamicLibrary.h"

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
#else
    #include <dlfcn.h>
#endif

namespace lib7z::system {

struct DynamicLibrary::Impl {
#ifdef _WIN32
    HMODULE module;
#else
    void* module;
#endif

    Impl()
        :
#ifdef _WIN32
          module(nullptr)
#else
          module(nullptr)
#endif
    {
    }

    ~Impl() {
        if (module) {
#ifdef _WIN32
            FreeLibrary(module);
#else
            dlclose(module);
#endif
            module = nullptr;
        }
    }
};

DynamicLibrary::DynamicLibrary() : _impl(std::make_unique<Impl>()) {}

DynamicLibrary::~DynamicLibrary() = default;

auto DynamicLibrary::load(const char* path) -> VoidResult {
    if (_impl->module)
        return ErrorCode::InvalidArg; // already loaded

#ifdef _WIN32
    int wideLen = MultiByteToWideChar(CP_UTF8, 0, path, -1, nullptr, 0);
    if (wideLen == 0)
        return ErrorCode::InvalidArg;
    std::wstring wpath(wideLen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath.data(), wideLen);

    _impl->module = LoadLibraryW(wpath.c_str());
    if (!_impl->module)
        return ErrorCode::Fail;
#else
    _impl->module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!_impl->module)
        return ErrorCode::Fail;
#endif
    return {};
}

auto DynamicLibrary::unload() -> VoidResult {
    if (!_impl->module)
        return {};
#ifdef _WIN32
    if (!FreeLibrary(_impl->module))
        return ErrorCode::Fail;
#else
    if (dlclose(_impl->module) != 0)
        return ErrorCode::Fail;
#endif
    _impl->module = nullptr;
    return {};
}

auto DynamicLibrary::getSymbol(const char* name) const -> void* {
    if (!_impl->module)
        return nullptr;
#ifdef _WIN32
    return reinterpret_cast<void*>(GetProcAddress(_impl->module, name));
#else
    return dlsym(_impl->module, name);
#endif
}

auto DynamicLibrary::isLoaded() const -> bool {
    return _impl->module != nullptr;
}

} // namespace lib7z::system
