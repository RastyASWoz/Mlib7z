#include "lib7z/mlib7z.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {
constexpr size_t kMaxInput = 1024 * 1024;

auto candidate(const uint8_t* data, size_t size) -> bool {
    // Keep mutation work focused on 7z, ZIP and TAR, including short headers.
    return size < 6 || (data[0] == 0x37 && data[1] == 0x7a) || (data[0] == 'P' && data[1] == 'K') ||
           (size >= 262 && std::memcmp(data + 257, "ustar", 5) == 0);
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > kMaxInput || !candidate(data, size))
        return 0;
    auto opened = mlib7z::Archive::openMemory(data, size);
    if (!opened)
        return 0;
    auto& archive = **opened;
    const auto format = archive.formatName();
    if (format != "7z" && format != "Zip" && format != "Tar")
        return 0;
    const auto count = archive.count();
    (void)archive.isHeaderEncrypted();
    (void)archive.encoding();
    for (size_t index = 0; index < std::min(count, size_t{8}); ++index) {
        auto entry = archive.item(index);
        if (!entry)
            continue;
        // Only the first 7z item: later solid entries could decode large predecessors.
        if (!entry->isDir && !entry->encrypted && entry->size > 0 && entry->size <= 4096 &&
            entry->packedSize <= 65536 && (format != "7z" || index == 0)) {
            std::vector<uint8_t> output;
            (void)archive.extractToMemory(index, output);
        }
    }
    (void)archive.item(count); // Invalid index must return an error.
    return 0;
}

#if !defined(LIB7Z_FUZZING_ENGINE) && (!defined(__SANITIZE_ADDRESS__) || defined(LIB7Z_FUZZ_SMOKE))
    #include <filesystem>
    #include <fstream>
    #include <iostream>
    #include <iterator>
    #include <stdexcept>
    #include <string>

int main(int argc, char** argv) {
    try {
        LLVMFuzzerTestOneInput(nullptr, 0);
        const uint8_t malformed[]{0x37, 0x50, 0x1f, 0xff};
        for (size_t size = 1; size <= sizeof(malformed); ++size)
            LLVMFuzzerTestOneInput(malformed, size);
        if (argc != 2)
            throw std::runtime_error("usage: test_fuzz_smoke CORPUS_DIRECTORY");
        size_t seeds = 0;
        size_t valid = 0;
        for (const auto& file : std::filesystem::directory_iterator(std::filesystem::u8path(argv[1]))) {
            if (!file.is_regular_file())
                continue;
            if (file.file_size() > kMaxInput)
                throw std::runtime_error("oversized smoke seed");
            std::ifstream input(file.path(), std::ios::binary);
            if (!input)
                throw std::runtime_error("cannot read seed");
            const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(input), {}};
            LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
            ++seeds;
            const auto name = file.path().filename().string();
            if (name == "seed.7z" || name == "seed.tar" || name == "stored.zip" || name == "deflated.zip") {
                auto archive = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
                if (!archive || (*archive)->count() != 1)
                    throw std::runtime_error("invalid seed: " + name);
                auto entry = (*archive)->item(0);
                if (!entry || entry->name != "seed.txt")
                    throw std::runtime_error("invalid seed metadata");
                std::vector<uint8_t> output;
                if (!(*archive)->extractToMemory(0, output) ||
                    std::string(output.begin(), output.end()) != "Mlib7z fuzz seed\n")
                    throw std::runtime_error("seed extraction failed: " + name);
                ++valid;
            }
        }
        if (valid != 4 || seeds < 8)
            throw std::runtime_error("incomplete corpus");
        std::cout << "Fuzz smoke passed: " << seeds << " seeds, " << valid << " valid archives\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
#endif
