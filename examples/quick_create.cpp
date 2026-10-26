#include "lib7z/mlib7z.hpp"

#include <filesystem>
#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        std::cout << "Usage: quick_create <source_directory> [archive_path.7z]\n";
        return 1;
    }
    const auto source = std::filesystem::u8path(argv[1]);
    const auto archive = std::filesystem::u8path(argc > 2 ? argv[2] : "archive.7z");

    // One call recursively packs the source, retaining its top-level name.
    auto result = mlib7z::Archive::create(archive, source);
    if (!result) {
        std::cerr << "Creation failed: " << static_cast<int>(result.error()) << '\n';
        return 2;
    }
    std::cout << "Created: " << archive << '\n';
    return 0;
}
