// lib7z/archive/Archive.h — Modern archive interfaces
// Replaces: CPP/7zip/Archive/IArchive.h (25 COM interfaces)
//   IInArchive  → ArchiveReader
//   IOutArchive → ArchiveWriter
//   IArchiveOpenCallback → IArchiveOpenCallback
//   IArchiveExtractCallback → IArchiveExtractCallback
//   IArchiveUpdateCallback → IArchiveUpdateCallback
//   IArchiveGetRawProps → merged into ArchiveItem
//   ISetProperties → setProperties()
//   IArchiveAllowTail → allowTail()

#ifndef LIB7Z_ARCHIVE_ARCHIVE_H
#define LIB7Z_ARCHIVE_ARCHIVE_H

#include "lib7z/codec/Coder.h"
#include "lib7z/io/Stream.h"
#include "lib7z/types.h"

#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace lib7z::archive {

// ====================================================================
// ArchiveItem — replaces PROPVARIANT-based property queries
// ====================================================================
struct ArchiveItem {
    std::string name; // kpidPath
    std::string rawName; // Original filename bytes, before decoding; empty if absent.
    bool nameIsUnicode = false; // An explicit Unicode name takes precedence over encoding overrides.
    UInt64 size; // kpidSize
    UInt64 packedSize; // kpidPackSize
    bool isDir; // kpidIsDir
    std::optional<FileTime> mTime; // kpidMTime
    std::optional<FileTime> cTime; // kpidCTime
    std::optional<FileTime> aTime; // kpidATime
    std::optional<UInt32> attrib; // kpidAttrib
    std::optional<UInt32> posixAttrib; // kpidPosixAttrib
    std::optional<UInt32> crc; // kpidCRC
    std::string user; // kpidUser
    std::string group; // kpidGroup
    std::string symLink; // kpidSymLink
    std::string hardLink; // kpidHardLink
    std::optional<UInt64> inode; // kpidINode
    std::optional<UInt32> hostOS; // kpidHostOS
    bool encrypted; // kpidEncrypted
    bool isAltStream = false; // named data stream attached to a host item

    // Format-specific extra properties
    std::unordered_map<UInt32, PropertyValue> extra;

    ArchiveItem() : size(0), packedSize(0), isDir(false), encrypted(false) {}
};

// ====================================================================
// Archive format flags
// ====================================================================
struct ArchiveFormatInfo {
    std::string name;
    std::vector<std::string> extensions;
    std::string addExtension;
    std::vector<Byte> signature; // magic bytes
    UInt32 signatureOffset;
    bool supportsWrite;
    UInt32 flags; // NArcInfoFlags
    std::string description;
};

// ====================================================================
// Callback interfaces
// ====================================================================
class IArchiveOpenCallback {
  public:
    virtual ~IArchiveOpenCallback() = default;

    virtual auto setTotal(const UInt64* files, const UInt64* bytes) -> void {
        (void)files;
        (void)bytes;
    }
    virtual auto setCompleted(const UInt64* files, const UInt64* bytes) -> void {
        (void)files;
        (void)bytes;
    }
};

enum class ExtractPhase { Reading, Decrypting, Decoding, Writing };

class IArchiveExtractCallback : public codec::IProgress {
  public:
    // completed is local to this stage; expected == 0 denotes indeterminate progress.
    virtual auto onExtractProgress(ExtractPhase phase, UInt64 completed, UInt64 expected) -> bool {
        (void)phase;
        (void)expected;
        return onProgress(nullptr, &completed);
    }

    virtual auto getStream(UInt32 index, std::unique_ptr<io::SequentialWriter>* outStream, Int32 askExtractMode)
        -> VoidResult = 0;
    virtual auto prepareOperation(Int32 askExtractMode) -> VoidResult {
        (void)askExtractMode;
        return {};
    }
    virtual auto setOperationResult(Int32 opRes) -> VoidResult {
        (void)opRes;
        return {};
    }
};

class IArchiveUpdateCallback : public codec::IProgress {
  public:
    virtual auto getUpdateItemInfo(UInt32 index, Int32* newData, Int32* newProps, UInt32* indexInArchive)
        -> VoidResult = 0;
    virtual auto getStream(UInt32 index, std::unique_ptr<io::SequentialReader>* inStream) -> VoidResult = 0;
    // Optional: return archive item name.
    virtual auto getArchiveName(UInt32 index, std::string* name) -> VoidResult {
        (void)index;
        (void)name;
        return ErrorCode::NotImplemented;
    }
    // Optional: return file modification time. Return ErrorCode::NotImplemented if not available.
    virtual auto getArchiveMTime(UInt32 index, FileTime* mtime) -> VoidResult {
        (void)index;
        (void)mtime;
        return ErrorCode::NotImplemented;
    }
    virtual auto setOperationResult(Int32 opRes) -> VoidResult {
        (void)opRes;
        return {};
    }
    // Optional: exact uncompressed length of getStream(). NotImplemented means unknown.
    virtual auto getArchiveSize(UInt32 index, UInt64* size) -> VoidResult {
        (void)index;
        (void)size;
        return ErrorCode::NotImplemented;
    }
    // The index identifies the current entry; completedItems counts entries written.
    virtual auto onItemProgress(UInt32 index, UInt64 itemBytes, UInt32 completedItems, UInt64 inSize, UInt64 outSize)
        -> bool {
        (void)index;
        (void)itemBytes;
        (void)completedItems;
        return onProgress(&inSize, &outSize);
    }
};

// ====================================================================
// ArchiveReader — replaces IInArchive
// ====================================================================
class ArchiveReader {
  public:
    virtual ~ArchiveReader() = default;

    // Set archive-level properties (replaces IArchiveOpenCallback password/property plumbing)
    virtual auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult {
        (void)names;
        (void)values;
        (void)numProps;
        return {};
    }

    // Open an archive from a stream
    virtual auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64* maxCheckStartPosition = nullptr,
                      IArchiveOpenCallback* callback = nullptr) -> VoidResult = 0;

    // Close the archive
    virtual auto close() -> void = 0;

    // True while encrypted metadata is waiting for a successful unlock.
    virtual auto isHeaderEncrypted() const -> bool { return false; }
    virtual auto unlock(const std::string& password) -> VoidResult {
        const std::string name = "password";
        const PropertyValue value = password;
        return setProperties(&name, &value, 1);
    }

    // Number of items in archive
    virtual auto numItems() const -> UInt32 = 0;

    // Get item at index
    virtual auto item(UInt32 index) -> Result<ArchiveItem> = 0;

    // Get a single property for an item
    virtual auto property(UInt32 index, UInt32 propId) -> Result<PropertyValue> {
        (void)index;
        (void)propId;
        return PropertyValue{};
    }

    // Extract items. indices sorted, numItems = -1 means "all"
    virtual auto extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult = 0;

    // Get an archive-level property
    virtual auto archiveProperty(UInt32 propId) -> Result<PropertyValue> {
        (void)propId;
        return PropertyValue{};
    }

    // Number of item properties
    virtual auto numProperties() const -> UInt32 { return 0; }

    // Get property info by index
    virtual auto propertyInfo(UInt32 index, std::string* name, UInt32* propId) const -> VoidResult {
        (void)index;
        (void)name;
        (void)propId;
        return ErrorCode::NotImplemented;
    }

    // Get raw stream for item (for embedded/hard-linked items)
    virtual auto getRawStream(UInt32 index, std::unique_ptr<io::SequentialReader>* stream) -> VoidResult {
        (void)index;
        (void)stream;
        return ErrorCode::NotImplemented;
    }
};

// ====================================================================
// ArchiveWriter — replaces IOutArchive
// ====================================================================
class ArchiveWriter {
  public:
    virtual ~ArchiveWriter() = default;

    // Create/write archive items to output stream
    virtual auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems,
                             IArchiveUpdateCallback* callback) -> VoidResult = 0;

    // File time type preference
    virtual auto fileTimeType() const -> UInt32 { return 0; }

    // Set archive-level properties (replaces ISetProperties)
    virtual auto setProperties(const std::string* names, const PropertyValue* values, UInt32 numProps) -> VoidResult {
        (void)names;
        (void)values;
        (void)numProps;
        return {};
    }
};

} // namespace lib7z::archive

#endif // LIB7Z_ARCHIVE_ARCHIVE_H
