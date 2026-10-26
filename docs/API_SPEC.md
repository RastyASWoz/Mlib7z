# API Specification

[English](API_SPEC.md) | [中文说明](API_SPEC_zh.md)

**Version**: 1.1  
**Scope**: Functional interface specifications for the modern C++17 facade (`mlib7z::Archive`) and the cross-language C-ABI (`lib7z.h`).

---

## 1. Modern C++17 Facade (`namespace mlib7z`)

Header: `<lib7z/mlib7z.hpp>`

### 1.1 Progress Feedback and Cancellation

```cpp
namespace mlib7z {

struct ProgressInfo {
    std::string currentItem;            // Relative path of the item currently being processed
    uint64_t currentItemBytes = 0;      // Bytes processed for the current item
    uint64_t currentItemTotalBytes = 0; // Total uncompressed size of the current item
    uint64_t totalBytesProcessed = 0;   // Cumulative bytes processed across the entire archive
    uint64_t totalBytesExpected = 0;    // Expected total uncompressed bytes
    size_t completedItems = 0;          // Number of fully completed items
    size_t totalItems = 0;              // Total number of items in the archive
};

// Synchronous callback. Return false to abort the operation.
// Cancellation immediately returns ErrorCode::ProgressAbort and rolls back partial output files.
using ProgressCallback = std::function<bool(const ProgressInfo& info)>;

} // namespace mlib7z
```

### 1.2 Configuration Structures and Policies

```cpp
namespace mlib7z {

enum class OverwritePolicy {
    Always,        // Overwrite existing files on disk
    Skip,          // Skip extraction if target file exists
    RenameOutput,  // Append numerical suffix to output filename (e.g. file_1.txt)
    RenameExisting // Move existing file aside before writing
};

enum class ErrorPolicy {
    Abort,           // Abort on the first extraction error encountered
    SkipAndContinue  // Log failed item and proceed with remaining entries
};

struct ExtractOptions {
    OverwritePolicy overwritePolicy = OverwritePolicy::Always;
    bool preserveTimestamps = true;          // Restore mtime timestamps
    bool preservePosixAttributes = true;     // Restore POSIX modes (chmod) and Win32 readonly attributes
    bool preserveLinks = true;               // Restore symbolic links and hard links safely
    bool stripPath = false;                  // Flatten directory structure
    ErrorPolicy errorPolicy = ErrorPolicy::Abort;
    bool preserveAlternateStreams = false;   // Preserve Windows NTFS alternate data streams
    ProgressCallback onProgress = nullptr;   // Progress feedback and cancellation hook
};

struct CreateOptions {
    std::string format = "";                 // "7z", "zip", "tar", "gzip", "bzip2", "xz" (empty = deduce from path)
    int compressionLevel = -1;               // -1 = format default, 0 = store only, 1..9 = compression level
    std::string method = "";                 // "lzma", "lzma2", "deflate", "copy"
    std::optional<bool> solid = std::nullopt;// Enable or disable solid archiving
    std::string password = "";               // Encryption passphrase
    std::optional<bool> headerEncryption = std::nullopt; // Enable header encryption (hide file names, 7z only)
    std::optional<std::string> encryptionMethod = std::nullopt; // "AES256" or "ZipCrypto"
    std::filesystem::path baseDir = "";      // Base directory for relative archive path calculation
    ProgressCallback onProgress = nullptr;   // Creation progress hook
};

struct ExtractResult {
    size_t okCount = 0;
    size_t errCount = 0;
    std::vector<std::string> failedFiles;
};

} // namespace mlib7z
```

### 1.3 Archive Facade (`mlib7z::Archive`)

```cpp
namespace mlib7z {

class Archive {
public:
    // Factory: open archive from filesystem path with format autodetection and optional password
    static Result<std::unique_ptr<Archive>> open(
        const std::filesystem::path& path,
        const std::string& password = "",
        const std::string& formatHint = ""
    );

    // Factory: open archive from in-memory byte buffer
    static Result<std::unique_ptr<Archive>> openMemory(
        const uint8_t* data,
        size_t size,
        const std::string& password = ""
    );

    // Factory: open archive without password, returning a locked Archive handle if headers are encrypted
    static Result<std::unique_ptr<Archive>> openLocked(
        const std::filesystem::path& path,
        const std::string& formatHint = ""
    );
    static Result<std::unique_ptr<Archive>> openMemoryLocked(
        const uint8_t* data,
        size_t size
    );

    virtual ~Archive() = default;

    // Format & Encoding
    virtual std::string formatName() const = 0;
    virtual std::string encoding() const = 0;
    virtual VoidResult setEncoding(const std::string& encodingName) = 0; // "UTF-8", "GBK", "Big5", "Shift-JIS", etc.

    // Header Encryption
    virtual bool isHeaderEncrypted() const = 0;
    virtual VoidResult unlock(const std::string& password) = 0;

    // Metadata Queries
    virtual size_t count() const = 0;
    virtual size_t volumeCount() const = 0;
    virtual std::vector<std::filesystem::path> volumePaths() const = 0;
    virtual size_t rootItemCount() const = 0;
    virtual bool hasSingleRootFolder() const = 0;
    virtual std::string rootFolderName() const = 0;
    virtual std::vector<ArchiveItem> items() const = 0;
    virtual Result<ArchiveItem> item(size_t index) const = 0;

    // In-memory Extraction (bounded by 1 GiB decompression defense)
    virtual VoidResult extractToMemory(size_t index, std::vector<uint8_t>& outBuffer) = 0;

    // Filesystem Extraction
    virtual Result<ExtractResult> extract(
        const std::vector<size_t>& indices,
        const std::filesystem::path& destDir,
        const ExtractOptions& options = {}
    ) = 0;
    virtual VoidResult extractAll(
        const std::filesystem::path& destDir,
        const ExtractOptions& options = {}
    ) = 0;
    virtual VoidResult extractItem(
        size_t index,
        const std::filesystem::path& destPath,
        const ExtractOptions& options = {}
    ) = 0;

    // Integrity Verification
    virtual Result<ExtractResult> test(const std::vector<size_t>& indices = {}) = 0;

    // Static Helpers: Creation via Atomic Replacement
    static VoidResult create(
        const std::filesystem::path& archivePath,
        const std::vector<std::filesystem::path>& paths,
        const CreateOptions& options = {}
    );
    static VoidResult create(
        const std::filesystem::path& archivePath,
        const std::filesystem::path& sourcePath,
        const CreateOptions& options = {}
    );
};

// Transactional Archive Updater (modifications are staged privately and applied atomically upon commit)
class ArchiveTransaction {
public:
    explicit ArchiveTransaction(const std::filesystem::path& archivePath, const CreateOptions& options = {});
    ~ArchiveTransaction();

    auto addFile(const std::filesystem::path& sourcePath, const std::string& entryName = "") -> VoidResult;
    auto remove(const std::string& pattern) -> VoidResult;
    auto rename(const std::string& oldName, const std::string& newName) -> VoidResult;
    auto commit() -> VoidResult;
    void abort();
};

} // namespace mlib7z
```

---

## 2. Cross-Language C-ABI (`lib7z.h`)

Header: `<lib7z/ffi/lib7z.h>`

### 2.1 ABI Stability & Error Codes
- Pure C89/C99 compatibility using opaque pointers (`mlib7z_archive_t`).
- All entry points wrapped in comprehensive `try/catch` handlers; no C++ exception will cross the ABI boundary.
- Memory allocated by the library must be freed using `mlib7z_free_memory()`.

```c
typedef enum {
    LIB7Z_OK = 0,
    LIB7Z_ERR_DATA_ERROR = 1,
    LIB7Z_ERR_OUT_OF_MEMORY = 2,
    LIB7Z_ERR_CRC_ERROR = 3,
    LIB7Z_ERR_UNSUPPORTED = 4,
    LIB7Z_ERR_INVALID_ARG = 5,
    LIB7Z_ERR_UNEXPECTED_END = 6,
    LIB7Z_ERR_READ_ERROR = 8,
    LIB7Z_ERR_WRITE_ERROR = 9,
    LIB7Z_ERR_ABORTED = 10,
    LIB7Z_ERR_FAIL = 11,
    LIB7Z_ERR_WRONG_PASSWORD = 100,
    LIB7Z_ERR_NOT_IMPLEMENTED = 101,
    LIB7Z_ERR_FILE_NOT_FOUND = 105,
    LIB7Z_ERR_DISK_FULL = 106,
    LIB7Z_ERR_PASSWORD_REQUIRED = 107,
    LIB7Z_ERR_VOLUME_MISSING = 108
} lib7z_error_t;

typedef struct mlib7z_archive_s* mlib7z_archive_t;

typedef struct {
    const char* name;       // UTF-8; borrowed view valid until unlock, set_encoding, or close
    uint64_t size;
    uint64_t packed_size;
    uint32_t mtime_unix;   // UTC Unix timestamp (seconds)
    int is_dir;
    int encrypted;
} mlib7z_item_info_t;

typedef struct {
    const char* current_item;
    uint64_t current_item_bytes;
    uint64_t current_item_total_bytes;
    uint64_t total_bytes_processed;
    uint64_t total_bytes_expected;
    size_t completed_items;
    size_t total_items;
} mlib7z_progress_info_t;

// C progress callback: return 0 to continue, non-zero to abort
typedef int (*mlib7z_progress_cb)(const mlib7z_progress_info_t* info, void* user_data);
```

### 2.2 Exported C Functions

```c
// Archive Lifetime
LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API void mlib7z_close(mlib7z_archive_t archive);

// Header Encryption
LIB7Z_API int mlib7z_is_header_encrypted(mlib7z_archive_t archive);
LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password);

// Encoding & Information
LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding);
LIB7Z_API lib7z_error_t mlib7z_get_encoding(mlib7z_archive_t archive, char* out_buf, size_t* inout_len);
LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info);

// Extraction
LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(
    mlib7z_archive_t archive, const char* dest_dir, mlib7z_progress_cb cb, void* user_data);
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory(
    mlib7z_archive_t archive, size_t index, uint8_t** out_data, size_t* out_size);
LIB7Z_API void mlib7z_free_memory(uint8_t* data);

// Creation
LIB7Z_API lib7z_error_t mlib7z_create_archive(
    const char* archive_path, const char** file_paths, size_t file_count, const char* password);
LIB7Z_API lib7z_error_t mlib7z_create_archive_with_progress(
    const char* archive_path, const char** file_paths, size_t file_count, const char* password,
    mlib7z_progress_cb cb, void* user_data);
```
