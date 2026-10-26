
#ifndef LIB7Z_API_H
#define LIB7Z_API_H

#ifdef LIB7Z_STATIC_DEFINE
    #define LIB7Z_API
    #define LIB7Z_NO_EXPORT
#else
    #ifndef LIB7Z_API
        #ifdef lib7z_ffi_EXPORTS
            /* We are building this library */
            #define LIB7Z_API __declspec(dllexport)
        #else
            /* We are using this library */
            #define LIB7Z_API __declspec(dllimport)
        #endif
    #endif

    #ifndef LIB7Z_NO_EXPORT
        #define LIB7Z_NO_EXPORT
    #endif
#endif

#ifndef LIB7Z_DEPRECATED
    #define LIB7Z_DEPRECATED __declspec(deprecated)
#endif

#ifndef LIB7Z_DEPRECATED_EXPORT
    #define LIB7Z_DEPRECATED_EXPORT LIB7Z_API LIB7Z_DEPRECATED
#endif

#ifndef LIB7Z_DEPRECATED_NO_EXPORT
    #define LIB7Z_DEPRECATED_NO_EXPORT LIB7Z_NO_EXPORT LIB7Z_DEPRECATED
#endif

/* NOLINTNEXTLINE(readability-avoid-unconditional-preprocessor-if) */
#if 0 /* DEFINE_NO_DEPRECATED */
    #ifndef LIB7Z_NO_DEPRECATED
        #define LIB7Z_NO_DEPRECATED
    #endif
#endif

#endif /* LIB7Z_API_H */
