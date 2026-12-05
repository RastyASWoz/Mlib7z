// A normal C++ consumer: this target intentionally has no WHOLEARCHIVE flags.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include <cstdio>
#include <cstring>
#include <stdexcept>
using namespace lib7z;
#define REQUIRE(value)                        \
    do {                                      \
        if (!(value))                         \
            throw std::runtime_error(#value); \
    } while (0)
int main() {
    try {
        auto& archives = core::ArchiveRegistry::instance();
        for (const auto* format : {"7z", "Zip", "Tar", "GZip", "BZip2", "XZ", "Split"})
            REQUIRE(archives.createReader(format));
        REQUIRE(archives.createWriter("Zip"));
        for (const auto* format : {"Zstd", "Iso", "Udf", "Cab", "Wim", "Dmg", "HFS", "Ar", "Rpm", "Chm", "Z", "Cpio"}) {
#ifdef MLIB7Z_ENABLE_EXTENDED_FORMATS
            REQUIRE(archives.createReader(format));
#else
            REQUIRE(!archives.createReader(format));
            REQUIRE(!archives.createWriter(format));
#endif
        }
#ifdef MLIB7Z_ENABLE_UNRAR
        REQUIRE(archives.createReader("Rar"));
#else
        REQUIRE(!archives.createReader("Rar"));
#endif
        auto& codecs = core::CodecRegistry::instance();
        REQUIRE(codecs.createDecoder(0x30101) && codecs.createEncoder(0x30101));
        auto hash = core::HashRegistry::instance().createHasher("SHA256");
        REQUIRE(hash && hash->digestSize() == 32);
        const Byte abc[] = {'a', 'b', 'c'};
        Byte digest[32];
        hash->init();
        hash->update(abc, 3);
        hash->finalize(digest);
        const Byte expected[] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
        REQUIRE(!std::memcmp(digest, expected, 32));
        std::vector<Byte> emptyZip(22, 0);
        emptyZip[0] = 'P';
        emptyZip[1] = 'K';
        emptyZip[2] = 5;
        emptyZip[3] = 6;
        auto zipReader = archives.createReader("Zip");
        REQUIRE(zipReader->open(std::make_unique<io::MemoryReader>(emptyZip)));
        REQUIRE(!zipReader->numItems());
        const Byte zip[] = {'P', 'K', 3, 4}, seven[] = {'7', 'z', 0xbc, 0xaf, 0x27, 0x1c};
        for (const auto& test : std::vector<std::pair<std::vector<Byte>, std::string>>{{{zip, zip + 4}, "Zip"},
                                                                                       {{seven, seven + 6}, "7z"}}) {
            auto found = archives.findBySignature(test.first.data(), test.first.size());
            REQUIRE(found && found->info.name == test.second);
        }
        REQUIRE(!archives.findBySignature(nullptr, 10) && !archives.findBySignature(zip, 0) &&
                !archives.findBySignature(zip, 3));
        archive::ArchiveFormatInfo custom{};
        custom.name = "__predicate_veto";
        custom.signature = {'Q', 'V', 'T'};
        archives.add(
            core::ArchiveHandlerEntry{std::move(custom), nullptr, nullptr, [](const Byte*, size_t) { return 0; }});
        const Byte veto[] = {'Q', 'V', 'T'};
        REQUIRE(!archives.findBySignature(veto, sizeof(veto)));
        std::printf(
            "Ordinary C++ static consumer: formats=%zu, readers / writers / codecs / hashes / signatures passed\n",
            archives.formatCount() - 1);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
