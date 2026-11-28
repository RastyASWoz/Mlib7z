// mlib7z.hpp — Modern, easy-to-use C++17 facade for Mlib7z
// Designed for human C++ developers (RAII, zero raw COM callbacks, strong types)

#ifndef MLIB7Z_HPP
#define MLIB7Z_HPP

#include "lib7z/archive/Archive.h"
#include "lib7z/types.h"

#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace mlib7z {

// Re-export common types from lib7z
using ArchiveItem = lib7z::archive::ArchiveItem;
using ErrorCode = lib7z::ErrorCode;
template <typename T>
using Result = lib7z::Result<T>;
using VoidResult = lib7z::VoidResult;

enum class OverwritePolicy {
    Always, // Overwrite existing files
    Skip, // Leave existing files intact
    RenameOutput, // Generate a unique output name (file_1.txt, ...)
    RenameExisting // Move the existing file aside before extracting
};

enum class ErrorPolicy {
    Abort, // Stop extraction at the first error.
    SkipAndContinue // Record failed items and continue extracting.
};

enum class ProgressPhase { None, Packing, Encoding, Completed, Reading, Decrypting, Decoding, Writing };

struct ProgressInfo {
    std::string currentItem;
    uint64_t currentItemBytes = 0;
    uint64_t currentItemTotalBytes = 0;
    uint64_t totalBytesProcessed = 0; // Extraction: file bytes written or completed, excluding decoder work.
    uint64_t totalBytesExpected = 0;
    size_t completedItems = 0;
    size_t totalItems = 0;
    uint64_t totalBytesRead = 0; // Source reads; creation also includes intermediate TAR streams.
    uint64_t totalBytesEncoded = 0; // Encoder input, or decoder output including intermediate coder streams.
    uint64_t totalBytesCompressed = 0; // Bytes reported by the encoder.
    uint64_t totalBytesWritten = 0; // Archive extent during creation, file bytes written during extraction.
    uint64_t phaseBytesExpected = 0; // Zero denotes an indeterminate stage.
    uint64_t phaseBytesWritten = 0; // Bytes processed in this stage; resets between stages.
    ProgressPhase phase = ProgressPhase::None;
};

// Called synchronously. Return false before Completed to cancel with ErrorCode::ProgressAbort.
using ProgressCallback = std::function<bool(const ProgressInfo& info)>;

struct ExtractOptions {
    OverwritePolicy overwritePolicy = OverwritePolicy::Always;
    bool preserveTimestamps = true;
    bool preservePosixAttributes = true; // Restore POSIX modes and Windows read-only attributes
    bool preserveLinks = true; // Restore symbolic links and hard links
    bool stripPath = false; // Flatten paths and skip directory items
    ErrorPolicy errorPolicy = ErrorPolicy::Abort;
    bool preserveAlternateStreams = false;
    ProgressCallback onProgress = nullptr;
};

struct ExtractResult {
    size_t okCount = 0;
    size_t errCount = 0;
    std::vector<std::string> failedFiles = {};
};

struct CreateOptions {
    std::string format = ""; // Empty selects the archive path's extension.
    int compressionLevel = -1; // Format default, or 0-9.
    std::string method = "";
    std::optional<bool> solid = std::nullopt;
    std::string password = "";
    std::optional<bool> headerEncryption = std::nullopt;
    std::optional<std::string> encryptionMethod = std::nullopt;
    std::filesystem::path baseDir = "";
    uint64_t volumeSize = 0; // 0 = single file; >0 splits output into .001, .002, ...
    ProgressCallback onProgress = nullptr;
    std::optional<uint64_t> solidBlockSize;
    uint32_t threads = 0;
    uint32_t dictionarySize = 0;
    std::string filenameEncoding;
};

// A transaction is single-use. Failed queued operations also make commit fail.
// Deletes/renames apply to existing entries; additions then replace or append.
class ArchiveTransaction {
  public:
    explicit ArchiveTransaction(const std::filesystem::path& archivePath, const CreateOptions& options = {});
    ~ArchiveTransaction();
    ArchiveTransaction(const ArchiveTransaction&) = delete;
    ArchiveTransaction& operator=(const ArchiveTransaction&) = delete;
    ArchiveTransaction(ArchiveTransaction&& other) noexcept;
    ArchiveTransaction& operator=(ArchiveTransaction&& other) noexcept;

    // An empty entryName uses sourcePath.filename(). Directories are accepted
    // as individual entries; their children must be added separately.
    auto addFile(const std::filesystem::path& sourcePath, const std::string& entryName = "") -> VoidResult;
    // Exact names include descendants; '*' and '?' also match basenames.
    auto remove(const std::string& pattern) -> VoidResult;
    // Literal path and descendants, including names containing wildcard characters.
    auto removeExact(const std::string& path) -> VoidResult;
    // Rename an exact entry or directory prefix. The first matching rule wins.
    auto rename(const std::string& oldName, const std::string& newName) -> VoidResult;
    // Repack privately, replacing the destination atomically only on success.
    auto commit() -> VoidResult;
    void abort();

  private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

// ====================================================================
// Archive Facade Interface
// ====================================================================
class Archive {
  public:
    static auto addFiles(const std::filesystem::path& archivePath,
                         const std::vector<std::pair<std::filesystem::path, std::string>>& items,
                         const CreateOptions& options = {}) -> VoidResult;
    static auto removeFiles(const std::filesystem::path& archivePath, const std::vector<std::string>& patterns,
                            const CreateOptions& options = {}) -> VoidResult;
    static auto renameFiles(const std::filesystem::path& archivePath,
                            const std::vector<std::pair<std::string, std::string>>& renames,
                            const CreateOptions& options = {}) -> VoidResult;

    // Recursively collect regular files, retaining each input's top-level name
    // unless baseDir supplies the relative root. GZ/BZ2/XZ accept one file.
    // The destination is replaced atomically only after successful creation.
    static auto create(const std::filesystem::path& archivePath, const std::vector<std::filesystem::path>& paths,
                       const CreateOptions& options = {}) -> VoidResult;
    static auto create(const std::filesystem::path& archivePath, const std::filesystem::path& sourcePath,
                       const CreateOptions& options = {}) -> VoidResult;

    // Factory: Open an archive file from disk with automatic format detection.
    // Supports an optional password and case-insensitive registered format name.
    static auto open(const std::filesystem::path& path, const std::string& password = "",
                     const std::string& formatHint = "") -> Result<std::unique_ptr<Archive>>;

    // Factory: Open an archive from an in-memory byte buffer with format detection.
    // The underlying reader creates a stream adapter over the provided memory.
    static auto openMemory(const uint8_t* data, size_t size, const std::string& password = "")
        -> Result<std::unique_ptr<Archive>>;

    // Open without a password, retaining a locked instance when metadata is
    // encrypted. Locked instances expose no items until unlock succeeds.
    static auto openLocked(const std::filesystem::path& path, const std::string& formatHint = "")
        -> Result<std::unique_ptr<Archive>>;
    // The caller must keep data alive and unchanged until the archive is destroyed.
    static auto openMemoryLocked(const uint8_t* data, size_t size) -> Result<std::unique_ptr<Archive>>;

    virtual ~Archive() = default;

    // Borrowed reader for internal migration; valid only during this archive's lifetime.
    virtual auto rawReader() -> lib7z::archive::ArchiveReader* { return nullptr; }

    // Returns the identified format name (e.g. "7z", "Zip", "Tar", "GZip", etc.)
    virtual auto formatName() const -> std::string = 0;

    // Empty means the reader's default decoding. Overrides apply to legacy names.
    virtual auto encoding() const -> std::string = 0;
    // An empty name restores default decoding. Failure leaves names unchanged.
    virtual auto setEncoding(const std::string& encodingName) -> VoidResult = 0;

    // True while encrypted metadata is waiting for a successful unlock.
    virtual auto isHeaderEncrypted() const -> bool = 0;
    virtual auto unlock(const std::string& password) -> VoidResult = 0;

    // Total number of items in the archive
    virtual auto count() const -> size_t = 0;

    virtual auto detectedOffset() const -> uint64_t { return 0; }
    virtual auto volumeCount() const -> size_t = 0;
    virtual auto volumePaths() const -> std::vector<std::filesystem::path> = 0;

    // Distinct top-level names; locked and empty archives return zero.
    virtual auto rootItemCount() const -> size_t = 0;
    // True only when every item belongs to one top-level directory.
    virtual auto hasSingleRootFolder() const -> bool = 0;
    // The enclosing directory's decoded name, or an empty string.
    virtual auto rootFolderName() const -> std::string = 0;

    // Query item metadata at given index
    virtual auto item(size_t index) const -> Result<ArchiveItem> = 0;

    // Retrieve all item descriptors in a single call
    virtual auto items() const -> std::vector<ArchiveItem> = 0;

    // Extract one item into a byte buffer, replacing it only on success.
    virtual auto extractToMemory(size_t index, std::vector<uint8_t>& outBuffer, uint64_t maxBytes = uint64_t{1} << 30) -> VoidResult = 0;

    // Extract given item indices (or all if indices is empty) to destDir.
    virtual auto extract(const std::vector<size_t>& indices, const std::filesystem::path& destDir,
                         const ExtractOptions& options = {}) -> Result<ExtractResult> = 0;

    // Test integrity of given item indices (or all if indices is empty) without disk writes.
    virtual auto test(const std::vector<size_t>& indices = {}) -> Result<ExtractResult> = 0;

    // Extract all items under destDir using their archive paths.
    virtual auto extractAll(const std::filesystem::path& destDir, const ExtractOptions& options = {}) -> VoidResult = 0;

    // Extract one item to the exact output path destPath.
    virtual auto extractItem(size_t index, const std::filesystem::path& destPath, const ExtractOptions& options = {})
        -> VoidResult = 0;
};

} // namespace mlib7z

#endif // MLIB7Z_HPP
