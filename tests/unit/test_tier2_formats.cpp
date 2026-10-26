#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/FormatDetector.h"
#include "lib7z/ffi/lib7z.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/mlib7z.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <type_traits>

using namespace lib7z;
namespace fs = std::filesystem;

#define REQUIRE(expr)                                                                                  \
    do {                                                                                               \
        if (!(expr))                                                                                   \
            throw std::runtime_error(std::string(#expr) + " (line " + std::to_string(__LINE__) + ")"); \
    } while (0)

namespace {
const std::string payload = "Tier 2 archive routing payload\n";
const std::string filename = "payload.txt";

class Update : public archive::IArchiveUpdateCallback {
  public:
    auto getUpdateItemInfo(UInt32, Int32* data, Int32* props, UInt32* old) -> VoidResult override {
        *data = 1;
        *props = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getArchiveName(UInt32, std::string* name) -> VoidResult override {
        *name = filename;
        return {};
    }
    auto getStream(UInt32, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        *input = std::make_unique<io::MemoryReader>(reinterpret_cast<const Byte*>(payload.data()), payload.size());
        return {};
    }
};

class Output : public io::SequentialWriter {
    io::MemoryWriter& _buffer;

  public:
    explicit Output(io::MemoryWriter& buffer) : _buffer(buffer) {}
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override { return _buffer.write(data, size); }
};

auto makeArchive(const std::string& format) -> std::vector<Byte> {
    auto writer = core::ArchiveRegistry::instance().createWriter(format);
    REQUIRE(writer);
    Update callback;
    io::MemoryWriter buffer;
    REQUIRE(writer->updateItems(std::make_unique<Output>(buffer), 1, &callback));
    return buffer.takeBuffer();
}

auto load(const fs::path& path) -> std::vector<Byte> {
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void detect(const std::vector<Byte>& bytes, const std::string& format, const std::string& hint = "") {
    io::MemoryReader reader(bytes);
    REQUIRE(reader.seek(1, io::SeekOrigin::Set));
    const auto result = core::FormatDetector::detectEx(&reader, hint);
    REQUIRE(result.format == format);
    REQUIRE(result.baseOffset == 0);
    REQUIRE(core::FormatDetector::detect(&reader, hint) == format);
    const auto position = reader.seek(0, io::SeekOrigin::Cur);
    REQUIRE(position && *position == 1);
}

#ifdef MLIB7Z_TEST_FFI
void checkCFormat(mlib7z_archive_t handle, const std::string& format) {
    char name[16]{};
    size_t length = sizeof(name);
    REQUIRE(mlib7z_format_name(handle, name, &length) == LIB7Z_OK);
    REQUIRE(std::string(name) == format);
}
#endif

// The same bytes exercise signature detection, both facade inputs and both ABI
// inputs. Generated CAB/ISO/Ar payloads also have an independent content oracle.
void checkArchive(const std::vector<Byte>& bytes, const std::string& format, const fs::path& output, bool generated) {
    REQUIRE(!bytes.empty());
    detect(bytes, format, ".bin");
    detect(bytes, format, ".dat");
    auto memory = mlib7z::Archive::openMemory(bytes.data(), bytes.size());
    REQUIRE(memory);
    REQUIRE((*memory)->formatName() == format);
    REQUIRE((*memory)->count() > 0);
    const auto items = (*memory)->items();
    REQUIRE(items.size() == (*memory)->count());
    size_t index = 0;
    while (index < items.size() && (items[index].isDir || items[index].size == 0))
        ++index;
    REQUIRE(index < items.size());
    REQUIRE(!items[index].name.empty());
    std::vector<Byte> extracted;
    REQUIRE((*memory)->extractToMemory(index, extracted));
    REQUIRE(extracted.size() == items[index].size);
    if (generated) {
        REQUIRE(items.size() == 1);
        REQUIRE(items[index].name == filename);
        REQUIRE(std::string(extracted.begin(), extracted.end()) == payload);
        REQUIRE((*memory)->extractAll(output / format));
        REQUIRE(load(output / format / filename) == extracted);
    }

    const auto path = output / (format + ".bin");
    {
        std::ofstream file(path, std::ios::binary);
        REQUIRE(file);
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        REQUIRE(file);
    }
    auto disk = mlib7z::Archive::open(path);
    REQUIRE(disk);
    REQUIRE((*disk)->formatName() == format);
    REQUIRE((*disk)->count() == items.size());
    std::vector<Byte> fromDisk;
    REQUIRE((*disk)->extractToMemory(index, fromDisk));
    REQUIRE(fromDisk == extracted);

#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t raw = nullptr;
    REQUIRE(mlib7z_open_memory(bytes.data(), bytes.size(), nullptr, &raw) == LIB7Z_OK);
    std::unique_ptr<std::remove_pointer_t<mlib7z_archive_t>, decltype(&mlib7z_close)> handle(raw, mlib7z_close);
    checkCFormat(handle.get(), format);
    size_t count = 0;
    REQUIRE(mlib7z_item_count(handle.get(), &count) == LIB7Z_OK);
    REQUIRE(count == items.size());
    uint8_t* data = nullptr;
    size_t size = 0;
    REQUIRE(mlib7z_extract_item_to_memory(handle.get(), index, &data, &size) == LIB7Z_OK);
    std::unique_ptr<uint8_t, decltype(&mlib7z_free_memory)> buffer(data, mlib7z_free_memory);
    REQUIRE(size == extracted.size());
    REQUIRE(std::memcmp(buffer.get(), extracted.data(), size) == 0);

    raw = nullptr;
    REQUIRE(mlib7z_open_file(path.u8string().c_str(), nullptr, &raw) == LIB7Z_OK);
    handle.reset(raw);
    checkCFormat(handle.get(), format);
#endif
}

void checkDetection() {
    detect({'M', 'S', 'C', 'F'}, "Cab", ".iso");
    detect({'M', 'S', 'W', 'I', 'M', 0, 0, 0}, "Wim", ".rpm");
    detect({0xED, 0xAB, 0xEE, 0xDB}, "Rpm", ".cab");
    detect({'!', '<', 'a', 'r', 'c', 'h', '>', '\n'}, "Ar", ".wim");

    std::vector<Byte> optical(0x8001 + 5);
    std::memcpy(optical.data() + 0x8001, "CD001", 5);
    detect(optical, "Iso", ".dat");
    for (const size_t offset : {size_t{0x8001}, size_t{0x8801}, size_t{0x9001}}) {
        for (const auto* identifier : {"BEA01", "NSR02", "NSR03", "TEA01"}) {
            optical.assign(offset + 5, 0);
            std::memcpy(optical.data() + offset, identifier, 5);
            detect(optical, "Udf", ".bin");
        }
    }
    std::vector<Byte> dmg(1024);
    std::memcpy(dmg.data() + dmg.size() - 512, "koly", 4);
    detect(dmg, "Dmg", ".bin");

    const std::vector<Byte> unknown = {'n', 'o', 'n', 'e'};
    for (const auto& extension : {"iso", "img", "udf", "cab", "wim", "swm", "esd", "dmg", "deb", "rpm"}) {
        const auto* entry = core::ArchiveRegistry::instance().findByExtension(extension);
        REQUIRE(entry && entry->createReader);
        detect(unknown, entry->info.name, extension);
    }
    detect(unknown, "Ar", ".DEB");
    detect(unknown, "Rpm", ".RPM");
    detect(unknown, "", ".unknown");
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3)
        return 1;
    try {
        const auto fixtures = fs::u8path(argv[1]);
        const auto output = fs::u8path(argv[2]);
        fs::create_directories(output);
        checkDetection();
        for (const auto* format : {"Cab", "Iso", "Ar"})
            checkArchive(makeArchive(format), format, output, true);
        checkArchive(load(fixtures / "wim/none.wim"), "Wim", output, false);
        checkArchive(load(fixtures / "unix-packages/gzip.rpm"), "Rpm", output, false);
        checkArchive(load(fixtures / "hfs-dmg/adc.dmg"), "Dmg", output, false);

        // Optical fixtures are stored compressed in the repository.
        const auto compressed = load(fixtures / "optical/udf-102.udf.xz");
        auto xz = mlib7z::Archive::openMemory(compressed.data(), compressed.size());
        REQUIRE(xz);
        std::vector<Byte> udf;
        REQUIRE((*xz)->extractToMemory(0, udf));
        checkArchive(udf, "Udf", output, false);
        std::puts("Tier 2 routing: passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "Tier 2 routing: %s\n", error.what());
        return 1;
    }
}
