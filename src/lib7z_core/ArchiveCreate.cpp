#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"

#include "Progress.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <limits>
#include <new>
#include <random>
#include <system_error>

#ifndef _WIN32
    #include <sys/stat.h>
#endif

namespace mlib7z {
namespace {
namespace fs = std::filesystem;

auto lower(std::string value) -> std::string {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

auto commonFormat(const std::string& name) -> bool {
    return name == "7z" || name == "zip" || name == "tar" || name == "gzip" || name == "bzip2" || name == "xz";
}

struct InputFile {
    fs::path path;
    std::string name;
    uint64_t size = 0;
};

class ProgressInput : public lib7z::io::SequentialReader {
    lib7z::io::FileInStream _file;
    std::shared_ptr<detail::ProgressState> _progress;

  public:
    explicit ProgressInput(std::shared_ptr<detail::ProgressState> progress) : _progress(std::move(progress)) {}

    auto open(const fs::path& path) -> VoidResult { return _file.open(path.u8string().c_str()); }

    auto read(lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        Z7_TRY(_progress->report());
        auto result = _file.read(data, std::min(size, lib7z::SizeT{64 * 1024}));
        if (!result)
            return result.error();
        if (*result)
            Z7_TRY(_progress->advance(*result));
        return *result;
    }
};

class CreateCallback : public lib7z::archive::IArchiveUpdateCallback {
    const std::vector<InputFile>& _files;
    std::shared_ptr<detail::ProgressState> _progress;
    bool _pending = false;

    auto completeItem() -> VoidResult {
        if (_pending) {
            ++_progress->info.completedItems;
            _pending = false;
            return _progress->report();
        }
        return {};
    }

  public:
    CreateCallback(const std::vector<InputFile>& files, const ProgressCallback& callback)
        : _files(files), _progress(std::make_shared<detail::ProgressState>(callback)) {
        _progress->info.totalItems = files.size();
        for (const auto& file : files)
            _progress->info.totalBytesExpected += file.size;
    }

    auto progressError() const -> ErrorCode { return _progress->error(); }

    auto onProgress(const lib7z::UInt64*, const lib7z::UInt64*) -> bool override {
        return _progress->report().has_value();
    }

    auto getUpdateItemInfo(lib7z::UInt32 index, lib7z::Int32* newData, lib7z::Int32* newProps, lib7z::UInt32* oldIndex)
        -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        *newData = *newProps = 1;
        *oldIndex = std::numeric_limits<lib7z::UInt32>::max();
        return {};
    }

    auto getStream(lib7z::UInt32 index, std::unique_ptr<lib7z::io::SequentialReader>* input) -> VoidResult override {
        input->reset();
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        // Some writers buffer all inputs and report one archive-level result.
        Z7_TRY(completeItem());
        _progress->info.currentItem = _files[index].name;
        _progress->info.currentItemBytes = 0;
        _progress->info.currentItemTotalBytes = _files[index].size;
        _pending = true;
        Z7_TRY(_progress->report());
        auto stream = std::make_unique<ProgressInput>(_progress);
        Z7_TRY(stream->open(_files[index].path));
        *input = std::move(stream);
        return {};
    }

    auto getArchiveName(lib7z::UInt32 index, std::string* name) -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        *name = _files[index].name;
        return {};
    }

    auto getArchiveMTime(lib7z::UInt32 index, lib7z::FileTime* modified) -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
#ifdef _WIN32
        const HANDLE file = CreateFileW(_files[index].path.c_str(), FILE_READ_ATTRIBUTES,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            return ErrorCode::ReadError;
        FILETIME stamp{};
        const BOOL success = GetFileTime(file, nullptr, nullptr, &stamp);
        CloseHandle(file);
        if (!success)
            return ErrorCode::ReadError;
        const auto converted =
            lib7z::time::fromNtfs((static_cast<lib7z::UInt64>(stamp.dwHighDateTime) << 32) | stamp.dwLowDateTime);
        if (!converted)
            return ErrorCode::ReadError;
        *modified = *converted;
#else
        struct stat info{};
        if (::stat(_files[index].path.c_str(), &info) != 0)
            return ErrorCode::ReadError;
        std::tm utc{};
        if (!gmtime_r(&info.st_mtime, &utc))
            return ErrorCode::ReadError;
    #if defined(__APPLE__)
        const auto nanos = info.st_mtimespec.tv_nsec;
    #else
        const auto nanos = info.st_mtim.tv_nsec;
    #endif
        *modified =
            lib7z::FileTime{static_cast<lib7z::UInt32>(utc.tm_year + 1900), static_cast<lib7z::Byte>(utc.tm_mon + 1),
                            static_cast<lib7z::Byte>(utc.tm_mday),          static_cast<lib7z::Byte>(utc.tm_hour),
                            static_cast<lib7z::Byte>(utc.tm_min),           static_cast<lib7z::Byte>(utc.tm_sec),
                            static_cast<lib7z::UInt32>(nanos / 100)};
#endif
        return {};
    }

    auto setOperationResult(lib7z::Int32 result) -> VoidResult override {
        if (progressError() != ErrorCode::Ok)
            return progressError();
        if (result != 0)
            return ErrorCode::DataError;
        return completeItem();
    }
};

class TemporaryArchive {
  public:
    fs::path path;
    bool owned = false;
    ~TemporaryArchive() {
        if (owned) {
            std::error_code ignored;
            fs::remove(path, ignored);
        }
    }
};

auto createArchive(const fs::path& archivePath, const std::vector<fs::path>& paths, const CreateOptions& options)
    -> VoidResult {
    if (archivePath.empty() || paths.empty() || options.compressionLevel < -1 || options.compressionLevel > 9)
        return ErrorCode::InvalidArg;

    TemporaryArchive temporary;
    auto& registry = lib7z::core::ArchiveRegistry::instance();
    std::unique_ptr<lib7z::archive::ArchiveWriter> writer;
    if (!options.format.empty()) {
        auto format = lower(options.format);
        if (format == "gz")
            format = "gzip";
        if (format == "bz2")
            format = "bzip2";
        if (!commonFormat(format))
            return ErrorCode::Unsupported;
        for (size_t i = 0; i < registry.formatCount(); ++i) {
            const auto& name = registry.formatInfo(i).name;
            if (lower(name) == format) {
                writer = registry.createWriter(name);
                break;
            }
        }
    } else {
        auto extension = lower(archivePath.extension().u8string());
        if (!extension.empty())
            extension.erase(0, 1);
        const auto* entry = registry.findWriterByExtension(extension);
        if (entry && entry->createWriter && commonFormat(lower(entry->info.name)))
            writer = entry->createWriter();
    }
    if (!writer)
        return ErrorCode::Unsupported;

    const auto target = fs::absolute(archivePath).lexically_normal();
    const bool targetExists = fs::exists(target);
    const auto base = options.baseDir.empty() ? fs::path{} : fs::absolute(options.baseDir).lexically_normal();
    std::vector<InputFile> files;
    auto collect = [&](const fs::path& file, const fs::path& root) -> VoidResult {
        if (file == target || (targetExists && fs::equivalent(file, target)))
            return {};
        const auto relative = file.lexically_relative(root).lexically_normal();
        fs::path safe;
        for (const auto& part : relative) {
            if (safe.empty() && (part == "." || part == ".."))
                continue;
            safe /= part;
        }
        if (safe.empty() || safe.has_root_path())
            return ErrorCode::InvalidArg;
        files.push_back({file, safe.generic_u8string(), fs::file_size(file)});
        return {};
    };
    for (const auto& path : paths) {
        if (path.empty())
            return ErrorCode::InvalidArg;
        auto source = fs::absolute(path).lexically_normal();
        while (source.filename().empty() && source.has_relative_path())
            source = source.parent_path();
        if (!fs::exists(source))
            return ErrorCode::FileNotFound;
        const auto root = base.empty() ? source.parent_path() : base;
        if (fs::is_directory(source)) {
            for (const auto& entry : fs::recursive_directory_iterator(source)) {
                if (entry.is_regular_file())
                    Z7_TRY(collect(entry.path(), root));
            }
        } else if (fs::is_regular_file(source)) {
            Z7_TRY(collect(source, root));
        } else {
            return ErrorCode::InvalidArg;
        }
    }
    if (files.empty() || files.size() > std::numeric_limits<lib7z::UInt32>::max())
        return ErrorCode::InvalidArg;

    std::vector<std::string> names{"password"};
    std::vector<lib7z::PropertyValue> values{options.password};
    if (options.compressionLevel >= 0) {
        names.emplace_back("mx");
        values.emplace_back(static_cast<lib7z::UInt32>(options.compressionLevel));
    }
    if (!options.method.empty()) {
        names.emplace_back("method");
        values.emplace_back(options.method);
    }
    if (options.solid) {
        names.emplace_back("solid");
        values.emplace_back(*options.solid);
    }
    if (options.headerEncryption) {
        names.emplace_back("he");
        values.emplace_back(*options.headerEncryption);
    }
    if (options.encryptionMethod) {
        names.emplace_back("encryption");
        values.emplace_back(*options.encryptionMethod);
    }
    Z7_TRY(writer->setProperties(names.data(), values.data(), static_cast<lib7z::UInt32>(names.size())));

    auto output = std::make_unique<lib7z::io::FileOutStream>();
    static std::atomic<lib7z::UInt64> sequence{0};
    std::random_device random;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        temporary.path = target.parent_path() / (".mlib7z-create-" + std::to_string(random()) + "-" +
                                                 std::to_string(sequence.fetch_add(1)) + ".tmp");
        auto created = output->createNew(temporary.path.u8string().c_str());
        if (created) {
            temporary.owned = true;
            break;
        }
        if (!fs::exists(temporary.path))
            return created.error();
    }
    if (!temporary.owned)
        return ErrorCode::WriteError;
    CreateCallback callback(files, options.onProgress);
    // Writers own the output and item streams until updateItems/destruction completes.
    auto result = writer->updateItems(std::move(output), static_cast<lib7z::UInt32>(files.size()), &callback);
    if (callback.progressError() != ErrorCode::Ok)
        return callback.progressError();
    Z7_TRY(result);
    writer.reset();
#ifdef _WIN32
    if (!MoveFileExW(temporary.path.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return ErrorCode::WriteError;
#else
    std::error_code error;
    fs::rename(temporary.path, target, error);
    if (error)
        return ErrorCode::WriteError;
#endif
    temporary.owned = false;
    return {};
}
} // namespace

auto Archive::create(const fs::path& archivePath, const std::vector<fs::path>& paths, const CreateOptions& options)
    -> VoidResult {
    try {
        return createArchive(archivePath, paths, options);
    } catch (const std::bad_alloc&) { return ErrorCode::OutOfMemory; } catch (const fs::filesystem_error&) {
        return ErrorCode::ReadError;
    } catch (...) { return ErrorCode::Fail; }
}

auto Archive::create(const fs::path& archivePath, const fs::path& sourcePath, const CreateOptions& options)
    -> VoidResult {
    try {
        return create(archivePath, std::vector<fs::path>{sourcePath}, options);
    } catch (const std::bad_alloc&) { return ErrorCode::OutOfMemory; } catch (...) {
        return ErrorCode::Fail;
    }
}
} // namespace mlib7z
