#ifndef LIB7Z_ARCHIVE_CRYPTO_INIT_H
#define LIB7Z_ARCHIVE_CRYPTO_INIT_H

#include "Aes.h"
#include "Sha1.h"
#include "Sha256.h"

namespace lib7z::archive {
// Share one initialization guard across archive readers and writers: these C
// routines update process-wide tables and hardware dispatch pointers.
inline void prepareArchiveCrypto() {
    static const bool initialized = [] {
        AesGenTables();
        Sha1Prepare();
        Sha256Prepare();
        return true;
    }();
    (void)initialized;
}
}

#endif
