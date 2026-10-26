# Mlib7z 接口设计规格书

[English](API_SPEC.md) | [中文说明](API_SPEC_zh.md)

**版本**：1.1  
**定位**：现代 C++17 易用门面（`mlib7z::Archive`）与跨语言 C-ABI（`lib7z.h`）标准接口规格。

---

## 一、 现代 C++17 易用层 (`namespace mlib7z`)

头文件：`<lib7z/mlib7z.hpp>`

### 1. 进度反馈与中断机制

```cpp
namespace mlib7z {

struct ProgressInfo {
    std::string currentItem;            // 当前正在处理的文件相对路径
    uint64_t currentItemBytes = 0;      // 当前文件已解压/压缩字节数
    uint64_t currentItemTotalBytes = 0; // 当前文件总原始字节数
    uint64_t totalBytesProcessed = 0;   // 全局已处理累计字节数
    uint64_t totalBytesExpected = 0;    // 全局预计总原始字节数
    size_t completedItems = 0;          // 已完成的文件数
    size_t totalItems = 0;              // 归档总文件数
};

// 同步进度回调：返回 false 表示调用方请求中断操作。
// 中断将立即返回 ErrorCode::ProgressAbort 并自动触发 RAII 清理已写出的半成品文件。
using ProgressCallback = std::function<bool(const ProgressInfo& info)>;

} // namespace mlib7z
```

### 2. 配置策略结构体

```cpp
namespace mlib7z {

enum class OverwritePolicy {
    Always,        // 总是覆盖已有文件
    Skip,          // 跳过已有文件，保持磁盘现状
    RenameOutput,  // 自动增加后缀重命名输出文件 (如 file_1.txt)
    RenameExisting // 将已有文件重命名移开
};

enum class ErrorPolicy {
    Abort,           // 遇到首个错误立即中断解压
    SkipAndContinue  // 记录失败条目并继续提取后续文件
};

struct ExtractOptions {
    OverwritePolicy overwritePolicy = OverwritePolicy::Always;
    bool preserveTimestamps = true;          // 恢复修改时间戳 (mTime)
    bool preservePosixAttributes = true;     // 恢复 POSIX 权限 (chmod) 及 Win32 只读属性
    bool preserveLinks = true;               // 安全恢复软链接与硬链接 (Symlinks / Hardlinks)
    bool stripPath = false;                  // 展平目录结构
    ErrorPolicy errorPolicy = ErrorPolicy::Abort;
    bool preserveAlternateStreams = false;   // 保留 Windows NTFS 备用数据流
    ProgressCallback onProgress = nullptr;   // 细粒度进度与取消回调
};

struct CreateOptions {
    std::string format = "";                 // "7z", "zip", "tar", "gzip", "bzip2", "xz" (空则推导后缀)
    int compressionLevel = -1;               // -1 = 默认, 0 = 仅存储, 1..9 = 压缩等级
    std::string method = "";                 // "lzma", "lzma2", "deflate", "copy" 等
    std::optional<bool> solid = std::nullopt;// 固实压缩开关
    std::string password = "";               // 密码
    std::optional<bool> headerEncryption = std::nullopt; // 7z 头加密（隐藏文件名）
    std::optional<std::string> encryptionMethod = std::nullopt; // 加密算法 ("AES256" 或 "ZipCrypto")
    std::filesystem::path baseDir = "";      // 相对路径根目录
    ProgressCallback onProgress = nullptr;   // 压缩进度回调
};

struct ExtractResult {
    size_t okCount = 0;
    size_t errCount = 0;
    std::vector<std::string> failedFiles;
};

} // namespace mlib7z
```

### 3. 核心对象生命周期与门面 (`mlib7z::Archive`)

```cpp
namespace mlib7z {

class Archive {
public:
    // 工厂方法：打开归档（自动通过 FormatDetector 嗅探格式，支持密码与格式提示）
    static Result<std::unique_ptr<Archive>> open(
        const std::filesystem::path& path,
        const std::string& password = "",
        const std::string& formatHint = ""
    );

    // 工厂方法：从内存字节流打开归档
    static Result<std::unique_ptr<Archive>> openMemory(
        const uint8_t* data,
        size_t size,
        const std::string& password = ""
    );

    // 工厂方法：无密码打开（头加密时保留 Locked 状态实例）
    static Result<std::unique_ptr<Archive>> openLocked(
        const std::filesystem::path& path,
        const std::string& formatHint = ""
    );
    static Result<std::unique_ptr<Archive>> openMemoryLocked(
        const uint8_t* data,
        size_t size
    );

    virtual ~Archive() = default;

    // 格式与编码
    virtual std::string formatName() const = 0;
    virtual std::string encoding() const = 0;
    virtual VoidResult setEncoding(const std::string& encodingName) = 0; // 支持 "UTF-8", "GBK", "Big5", "Shift-JIS" 等

    // 加密解锁交互
    virtual bool isHeaderEncrypted() const = 0;
    virtual VoidResult unlock(const std::string& password) = 0;

    // 拓扑与条目元数据查询
    virtual size_t count() const = 0;
    virtual size_t volumeCount() const = 0;
    virtual std::vector<std::filesystem::path> volumePaths() const = 0;
    virtual size_t rootItemCount() const = 0;
    virtual bool hasSingleRootFolder() const = 0;
    virtual std::string rootFolderName() const = 0;
    virtual std::vector<ArchiveItem> items() const = 0;
    virtual Result<ArchiveItem> item(size_t index) const = 0;

    // 内存提取（受 1 GiB 上限解压炸弹防御限制）
    virtual VoidResult extractToMemory(size_t index, std::vector<uint8_t>& outBuffer) = 0;

    // 目录提取（支持进度、覆盖策略、元数据与软硬链接恢复）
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

    // 完整性测试
    virtual Result<ExtractResult> test(const std::vector<size_t>& indices = {}) = 0;

    // 静态便捷方法：归档新建（原子替换机制）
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

// 事务更新类 (原子临时区 + 异常回滚保障)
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

## 二、 跨语言 C-ABI 规格 (`lib7z.h`)

头文件：`<lib7z/ffi/lib7z.h>`

### 1. 基础规范与错误码
- 纯 C89/C99 兼容，使用不透明指针（`mlib7z_archive_t`）。
- 所有函数使用 `try-catch (...)` 完整封闭，严禁任何 C++ 异常穿透 ABI 边界。
- 内存分配严格对称：由库分配的字节统一通过 `mlib7z_free_memory()` 销毁。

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
    const char* name;       // UTF-8; 借用生命周期直至 unlock / set_encoding / close
    uint64_t size;
    uint64_t packed_size;
    uint32_t mtime_unix;   // UTC Unix 秒数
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

// C 进度回调函数指针：返回 0 继续，非 0 中断操作
typedef int (*mlib7z_progress_cb)(const mlib7z_progress_info_t* info, void* user_data);
```

### 2. 核心导出接口

```c
// 归档生命周期
LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password, mlib7z_archive_t* out_archive);
LIB7Z_API void mlib7z_close(mlib7z_archive_t archive);

// 头加密与密码解锁
LIB7Z_API int mlib7z_is_header_encrypted(mlib7z_archive_t archive);
LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password);

// 编码与条目查询
LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding);
LIB7Z_API lib7z_error_t mlib7z_get_encoding(mlib7z_archive_t archive, char* out_buf, size_t* inout_len);
LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info);

// 提取与进度
LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(
    mlib7z_archive_t archive, const char* dest_dir, mlib7z_progress_cb cb, void* user_data);
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory(
    mlib7z_archive_t archive, size_t index, uint8_t** out_data, size_t* out_size);
LIB7Z_API void mlib7z_free_memory(uint8_t* data);

// 归档创建
LIB7Z_API lib7z_error_t mlib7z_create_archive(
    const char* archive_path, const char** file_paths, size_t file_count, const char* password);
LIB7Z_API lib7z_error_t mlib7z_create_archive_with_progress(
    const char* archive_path, const char** file_paths, size_t file_count, const char* password,
    mlib7z_progress_cb cb, void* user_data);
```
