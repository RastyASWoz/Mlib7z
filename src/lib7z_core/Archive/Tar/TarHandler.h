// TarHandler.h — Tar archive reader (pilot migration)
// Replaces: CPP/7zip/Archive/Tar/TarHandler.h (COM-based CHandler)

#ifndef LIB7Z_ARCHIVE_TAR_HANDLER_H
#define LIB7Z_ARCHIVE_TAR_HANDLER_H

#include "lib7z/archive/Archive.h"
#include "lib7z/core/ArchiveRegistry.h"

#include <string>
#include <vector>

namespace lib7z::archive {

class TarReader : public ArchiveReader {
  public:
    struct Item {
        std::string name;
        bool nameIsUnicode = false;
        UInt64 size;
        UInt64 headerOffset; // file offset of tar header
        UInt64 dataOffset; // file offset of file data
        bool isDir;
        Byte typeFlag; // tar typeflag
        FileTime mTime;
        FileTime aTime; // PAX atime
        FileTime cTime; // PAX ctime
        UInt32 mode; // POSIX file mode
        std::string user;
        std::string group;
        std::string symLink;
        std::string hardLink;
    };

  private:
    std::unique_ptr<io::RandomAccessReader> _stream;
    std::vector<Item> _items;
    bool _isOpen;

    auto parseHeader(UInt64 offset, Item& item) -> bool;

  public:
    TarReader() : _isOpen(false) {}

    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64* maxCheckStartPosition = nullptr,
              IArchiveOpenCallback* callback = nullptr) -> VoidResult override;

    auto close() -> void override;
    auto numItems() const -> UInt32 override;
    auto item(UInt32 index) -> Result<ArchiveItem> override;
    auto extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override;

    // Anchor for linker registration
    static void registerHandler();
};

} // namespace lib7z::archive

#endif // LIB7Z_ARCHIVE_TAR_HANDLER_H
