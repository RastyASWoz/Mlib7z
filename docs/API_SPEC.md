# API Specification

[English](API_SPEC.md) | [中文说明](API_SPEC_zh.md)

**Version**: 1.5.0

---

## 1. Modern C++17 Facade (`namespace mlib7z`)

Header: `<lib7z/mlib7z.hpp>`

### 1.1 Progress Reporting & Cancellation

```cpp
namespace mlib7z {

enum class ProgressPhase {
    None, Packing, Encoding, Completed, Reading, Decrypting, Decoding, Writing
};

struct ProgressInfo {
    std::string currentItem;
    uint64_t currentItemBytes = 0;
    uint64_t currentItemTotalBytes = 0;
    uint64_t totalBytesProcessed = 0;
    uint64_t totalBytesExpected = 0;
    size_t completedItems = 0;
    size_t totalItems = 0;
    uint64_t totalBytesRead = 0;
    uint64_t totalBytesEncoded = 0;
    uint64_t totalBytesCompressed = 0;
    uint64_t totalBytesWritten = 0;
    uint64_t phaseBytesExpected = 0;
    uint64_t phaseBytesWritten = 0;
    ProgressPhase phase = ProgressPhase::None;
};

// Return true to continue, false to cancel and clean up partial outputs.
using ProgressCallback = std::function<bool(const ProgressInfo& info)>;

} // namespace mlib7z
```

### 1.2 Options & Result Types

```cpp
namespace mlib7z {

enum class OverwritePolicy { Always, Skip, RenameOutput, RenameExisting };
enum class ErrorPolicy     { Abort, SkipAndContinue };

struct ExtractOptions {
    OverwritePolicy overwritePolicy = OverwritePolicy::Always;
    bool preserveTimestamps = true;
    bool preservePosixAttributes = true;
    bool preserveLinks = true;
    bool stripPath = false;
    ErrorPolicy errorPolicy = ErrorPolicy::Abort;
    bool preserveAlternateStreams = false;
    ProgressCallback onProgress = nullptr;
};

struct CreateOptions {
    std::string format;                                    // "7z", "zip", "tar", "gzip", "bzip2", "xz" (empty = auto)
    int compressionLevel = -1;                             // -1 = format default, 0 = store, 1..9
    std::string method;                                    // "lzma", "lzma2", "deflate", "copy"
    std::optional<bool> solid;
    std::string password;
    std::optional<bool> headerEncryption;                  // 7z only
    std::optional<std::string> encryptionMethod;           // "AES256" or "ZipCrypto"
    std::optional<uint32_t> threads;                       // worker count
    std::optional<uint64_t> volumeSize;                    // split volume size in bytes
    std::string filenameEncoding;                          // e.g. "UTF-8", "GBK"
    std::filesystem::path baseDir;
    ProgressCallback onProgress = nullptr;
};

struct ExtractResult {
    size_t okCount = 0;
    size_t errCount = 0;
    std::vector<std::string> failedFiles;
};

} // namespace mlib7z
```

### 1.3 `mlib7z::Archive` & `mlib7z::ArchiveTransaction`

```cpp
namespace mlib7z {

class Archive {
public:
    static Result<std::unique_ptr<Archive>> open(
        const std::filesystem::path& path,
        const std::string& password = "",
        const std::string& formatHint = "");

    static Result<std::unique_ptr<Archive>> openMemory(
        const uint8_t* data, size_t size, const std::string& password = "");

    static Result<std::unique_ptr<Archive>> openLocked(
        const std::filesystem::path& path, const std::string& formatHint = "");

    static Result<std::unique_ptr<Archive>> openMemoryLocked(
        const uint8_t* data, size_t size);

    virtual ~Archive() = default;

    // Format, encoding & header encryption
    virtual std::string formatName() const = 0;
    virtual std::string encoding() const = 0;
    virtual VoidResult setEncoding(const std::string& encodingName) = 0;
    virtual bool isHeaderEncrypted() const = 0;
    virtual VoidResult unlock(const std::string& password) = 0;

    // Metadata queries
    virtual size_t count() const = 0;
    virtual size_t volumeCount() const = 0;
    virtual std::vector<std::filesystem::path> volumePaths() const = 0;
    virtual size_t rootItemCount() const = 0;
    virtual bool hasSingleRootFolder() const = 0;
    virtual std::string rootFolderName() const = 0;
    virtual std::vector<ArchiveItem> items() const = 0;
    virtual Result<ArchiveItem> item(size_t index) const = 0;

    // Extraction & integrity verification
    virtual VoidResult extractToMemory(size_t index, std::vector<uint8_t>& outBuffer) = 0;
    virtual VoidResult extractToMemory(size_t index, std::vector<uint8_t>& outBuffer, uint64_t maxBytes) = 0;
    virtual Result<ExtractResult> extract(const std::vector<size_t>& indices,
                                          const std::filesystem::path& destDir,
                                          const ExtractOptions& options = {}) = 0;
    virtual VoidResult extractAll(const std::filesystem::path& destDir,
                                  const ExtractOptions& options = {}) = 0;
    virtual VoidResult extractItem(size_t index, const std::filesystem::path& destPath,
                                   const ExtractOptions& options = {}) = 0;
    virtual Result<ExtractResult> test(const std::vector<size_t>& indices = {}) = 0;

    // Archive creation
    static VoidResult create(const std::filesystem::path& archivePath,
                             const std::vector<std::filesystem::path>& paths,
                             const CreateOptions& options = {});
    static VoidResult create(const std::filesystem::path& archivePath,
                             const std::filesystem::path& sourcePath,
                             const CreateOptions& options = {});
};

class ArchiveTransaction {
public:
    explicit ArchiveTransaction(const std::filesystem::path& archivePath,
                                const CreateOptions& options = {});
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

## 2. Pure C ABI (`<lib7z/ffi/lib7z.h>`)

All C-ABI entry points use `extern "C"`, opaque handles (`mlib7z_archive_t`), and full C++ exception containment. Buffers returned by `mlib7z_extract_item_to_memory*` are released with `mlib7z_free_memory()`.

### 2.1 Version Query

```c
#define MLIB7Z_VERSION_MAJOR 1
#define MLIB7Z_VERSION_MINOR 5
#define MLIB7Z_VERSION_PATCH 0
#define MLIB7Z_VERSION_STRING "1.5.0"

LIB7Z_API const char* mlib7z_version(void);
```

### 2.2 Core Types & Error Codes

```c
typedef enum {
    LIB7Z_OK = 0,
    LIB7Z_ERR_DATA_ERROR = 1,
    LIB7Z_ERR_OUT_OF_MEMORY = 2,
    LIB7Z_ERR_CRC_ERROR = 3,
    LIB7Z_ERR_UNSUPPORTED = 4,
    LIB7Z_ERR_INVALID_ARG = 5,
    LIB7Z_ERR_UNEXPECTED_END = 6,
    LIB7Z_ERR_OUTPUT_EOF = 7,
    LIB7Z_ERR_READ_ERROR = 8,
    LIB7Z_ERR_WRITE_ERROR = 9,
    LIB7Z_ERR_ABORTED = 10,
    LIB7Z_ERR_FAIL = 11,
    LIB7Z_ERR_THREAD_ERROR = 12,
    LIB7Z_ERR_ARCHIVE_ERROR = 16,
    LIB7Z_ERR_NO_ARCHIVE = 17,
    LIB7Z_ERR_WRONG_PASSWORD = 100,
    LIB7Z_ERR_NOT_IMPLEMENTED = 101,
    LIB7Z_ERR_CLASS_NOT_AVAILABLE = 102,
    LIB7Z_ERR_INTERNAL_ERROR = 103,
    LIB7Z_ERR_ACCESS_DENIED = 104,
    LIB7Z_ERR_FILE_NOT_FOUND = 105,
    LIB7Z_ERR_DISK_FULL = 106,
    LIB7Z_ERR_PASSWORD_REQUIRED = 107,
    LIB7Z_ERR_VOLUME_MISSING = 108
} lib7z_error_t;

typedef struct mlib7z_archive_s* mlib7z_archive_t;

typedef struct {
    const char* name;      // UTF-8 borrowed view
    uint64_t size;
    uint64_t packed_size;
    uint32_t mtime_unix;
    int is_dir;
    int encrypted;
    uint32_t crc32;
    int has_crc;
    const char* sym_link;
    const char* hard_link;
} mlib7z_item_info_t;

// Return 0 to continue, non-zero to cancel with LIB7Z_ERR_ABORTED.
typedef int (*mlib7z_progress_cb)(const mlib7z_progress_info_t* info, void* user_data);
```

### 2.3 Primary Exported Functions

```c
// Open / unlock / close
LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password);
LIB7Z_API void mlib7z_close(mlib7z_archive_t archive);

// Metadata & encoding
LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info);
LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding);

// Extraction & testing
LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(mlib7z_archive_t archive, const char* dest_dir, mlib7z_progress_cb cb, void* user_data);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_options(mlib7z_archive_t archive, const char* dest_dir, const mlib7z_extract_options_t* options);
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory_limited(mlib7z_archive_t archive, size_t index, uint64_t max_bytes, uint8_t** out_data, size_t* out_size);
LIB7Z_API void mlib7z_free_memory(uint8_t* data);
LIB7Z_API lib7z_error_t mlib7z_test_all(mlib7z_archive_t archive, mlib7z_progress_cb cb, void* user_data);

// Creation
LIB7Z_API void mlib7z_create_options_init(mlib7z_create_options_t* options);
LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory(const char* archive_path, const char* source_dir, const mlib7z_create_options_t* options);
```

See `<lib7z/ffi/lib7z.h>` for the complete set of helper functions (`mlib7z_extract_options_init`, `mlib7z_extract_indices`, `mlib7z_volume_count`, `mlib7z_root_folder_name`, etc.).
