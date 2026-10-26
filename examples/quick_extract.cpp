#include "lib7z/mlib7z.hpp"

#include <filesystem>
#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: quick_extract <archive_path> [output_directory]\n";
        return 1;
    }
    const std::filesystem::path archivePath = argv[1];
    const std::filesystem::path destDir = (argc > 2) ? argv[2] : "output_extracted";
    // 1. Open archive with automatic format sniffing
    auto archiveResult = mlib7z::Archive::open(archivePath);
    if (!archiveResult) {
        std::cerr << "Failed to open archive: " << static_cast<int>(archiveResult.error()) << "\n";
        return 2;
    }
    auto& archive = *archiveResult.value();
    std::cout << "Opened archive format: " << archive.formatName() << "\n";
    std::cout << "Total items: " << archive.count() << "\n";

    // 2. Extract all items with safe path normalization and timestamp restoration
    mlib7z::ExtractOptions options;
    options.overwritePolicy = mlib7z::OverwritePolicy::Always;
    options.preserveTimestamps = true;
    auto extractResult = archive.extractAll(destDir, options);
    if (!extractResult) {
        std::cerr << "Extraction failed: " << static_cast<int>(extractResult.error()) << "\n";
        return 3;
    }
    std::cout << "Successfully extracted to: " << destDir << "\n";
    return 0;
}
