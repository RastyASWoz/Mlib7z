# API 接口规格书

[English](API_SPEC.md) | [中文说明](API_SPEC_zh.md)

**版本**：1.5.0

---

## 1. 现代 C++17 门面（`namespace mlib7z`）

头文件：`<lib7z/mlib7z.hpp>`

### 1.1 进度反馈与取消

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

// 返回 true 继续执行，返回 false 立即取消并清理半成品文件。
using ProgressCallback = std::function<bool(const ProgressInfo& info)>;

} // namespace mlib7z
```

### 1.2 配置选项与返回结构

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
    std::string format;                                    // "7z", "zip", "tar", "gzip", "bzip2", "xz"（空则按扩展名推断）
    int compressionLevel = -1;                             // -1 = 格式默认，0 = 存储，1..9
    std::string method;                                    // "lzma", "lzma2", "deflate", "copy"
    std::optional<bool> solid;
    std::string password;
    std::optional<bool> headerEncryption;                  // 仅 7z
    std::optional<std::string> encryptionMethod;           // "AES256" 或 "ZipCrypto"
    std::optional<uint32_t> threads;                       // 并发线程数
    std::optional<uint64_t> volumeSize;                    // 分卷大小（字节）
    std::string filenameEncoding;                          // 如 "UTF-8"、"GBK"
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

### 1.3 `mlib7z::Archive` 与 `mlib7z::ArchiveTransaction`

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

    // 格式、编码与头加密解锁
    virtual std::string formatName() const = 0;
    virtual std::string encoding() const = 0;
    virtual VoidResult setEncoding(const std::string& encodingName) = 0;
    virtual bool isHeaderEncrypted() const = 0;
    virtual VoidResult unlock(const std::string& password) = 0;

    // 元数据查询
    virtual size_t count() const = 0;
    virtual size_t volumeCount() const = 0;
    virtual std::vector<std::filesystem::path> volumePaths() const = 0;
    virtual size_t rootItemCount() const = 0;
    virtual bool hasSingleRootFolder() const = 0;
    virtual std::string rootFolderName() const = 0;
    virtual std::vector<ArchiveItem> items() const = 0;
    virtual Result<ArchiveItem> item(size_t index) const = 0;

    // 解压与完整性校验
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

    // 创建归档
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

## 2. 纯 C-ABI（`<lib7z/ffi/lib7z.h>`）

所有导出接口采用 `extern "C"`、不透明句柄（`mlib7z_archive_t`）与完整异常防火墙。由 `mlib7z_extract_item_to_memory*` 分配的缓冲区通过 `mlib7z_free_memory()` 释放。

### 2.1 版本查询

```c
#define MLIB7Z_VERSION_MAJOR 1
#define MLIB7Z_VERSION_MINOR 5
#define MLIB7Z_VERSION_PATCH 0
#define MLIB7Z_VERSION_STRING "1.5.0"

LIB7Z_API const char* mlib7z_version(void);
```

### 2.2 核心结构与错误码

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
    const char* name;      // UTF-8 借用视图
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

// 返回 0 继续，返回非 0 取消并返回 LIB7Z_ERR_ABORTED。
typedef int (*mlib7z_progress_cb)(const mlib7z_progress_info_t* info, void* user_data);
```

### 2.3 主要导出函数

```c
// 打开 / 解锁 / 关闭
LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password);
LIB7Z_API void mlib7z_close(mlib7z_archive_t archive);

// 元数据与字符集
LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info);
LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding);

// 解压与校验
LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(mlib7z_archive_t archive, const char* dest_dir, mlib7z_progress_cb cb, void* user_data);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_options(mlib7z_archive_t archive, const char* dest_dir, const mlib7z_extract_options_t* options);
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory_limited(mlib7z_archive_t archive, size_t index, uint64_t max_bytes, uint8_t** out_data, size_t* out_size);
LIB7Z_API void mlib7z_free_memory(uint8_t* data);
LIB7Z_API lib7z_error_t mlib7z_test_all(mlib7z_archive_t archive, mlib7z_progress_cb cb, void* user_data);

// 创建归档
LIB7Z_API void mlib7z_create_options_init(mlib7z_create_options_t* options);
LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory(const char* archive_path, const char* source_dir, const mlib7z_create_options_t* options);
```

完整辅助函数清单（`mlib7z_extract_options_init`、`mlib7z_extract_indices`、`mlib7z_volume_count`、`mlib7z_root_folder_name` 等）请参阅 `<lib7z/ffi/lib7z.h>`。
