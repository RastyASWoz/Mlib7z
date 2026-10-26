#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/FileStream.h"

#include "Common.h"

#include <cstdio>

using namespace lib7z;

int cmdHash(const Options& opts) {
    if (opts.archivePath.empty()) {
        std::fprintf(stderr, "ERROR: No file specified\n");
        return 1;
    }
    auto hasher = core::HashRegistry::instance().createHasher(opts.hashMethod);
    if (!hasher) {
        std::fprintf(stderr, "ERROR: Unknown hash method: %s\n", opts.hashMethod.c_str());
        std::fprintf(stderr,
                     "Available: CRC32 CRC64 SHA1 SHA256 SHA384 SHA512 BLAKE2sp MD5 XXH64 HMAC_SHA1 HMAC_SHA256\n");
        return 1;
    }
    std::vector<std::string> files{opts.archivePath};
    files.insert(files.end(), opts.filters.begin(), opts.filters.end());
    bool failed = false;
    for (auto& f : files) {
        hasher->init();
        io::FileInStream fs;
        auto res = fs.open(f.c_str());
        if (!res) {
            std::fprintf(stderr, "ERROR: Cannot open: %s\n", f.c_str());
            failed = true;
            continue;
        }
        Byte buf[65536];
        for (;;) {
            auto r = fs.read(buf, sizeof(buf));
            if (!r) {
                failed = true;
                break;
            }
            SizeT nr = r.value();
            if (nr == 0)
                break;
            hasher->update(buf, nr);
        }
        std::vector<Byte> digest(hasher->digestSize());
        hasher->finalize(digest.data());
        // Print hex digest
        for (auto b : digest)
            std::printf("%02x", b);
        std::printf("  %s\n", f.c_str());
    }
    return failed ? 1 : 0;
}
