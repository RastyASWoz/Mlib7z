#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"

#include "Archive/Tar/TarLayout.h"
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
    bool isDir = false;
};

struct CreateProgress {
    detail::ProgressState state;
    std::atomic<uint64_t> read{0};
    std::atomic<bool> cancelled{false};
    uint64_t written = 0;

    explicit CreateProgress(const ProgressCallback& callback) : state(callback) {}
};

class ProgressInput : public lib7z::io::SequentialReader {
    lib7z::io::FileInStream _file;
    std::shared_ptr<CreateProgress> _progress;

  public:
    explicit ProgressInput(std::shared_ptr<CreateProgress> progress) : _progress(std::move(progress)) {}

    auto open(const fs::path& path) -> VoidResult { return _file.open(path.u8string().c_str()); }

    auto read(lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        if (_progress->cancelled)
            return ErrorCode::ProgressAbort;
        auto result = _file.read(data, std::min(size, lib7z::SizeT{64 * 1024}));
        if (!result)
            return result.error();
        _progress->read += *result;
        return *result;
    }
};

class ProgressOutput : public lib7z::io::RandomAccessWriter {
    lib7z::io::RandomAccessWriter& _out;
    CreateProgress& _progress;
    uint64_t _position = 0;

  public:
    ProgressOutput(lib7z::io::RandomAccessWriter& output, CreateProgress& progress)
        : _out(output), _progress(progress) {}

    auto write(const lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        auto result = _out.write(data, size);
        if (!result)
            return result.error();
        _position += *result;
        _progress.written = std::max(_progress.written, _position);
        return *result;
    }
    auto seek(lib7z::Int64 offset, lib7z::io::SeekOrigin origin) -> Result<lib7z::UInt64> override {
        auto position = _out.seek(offset, origin);
        if (position)
            _position = *position;
        return position;
    }
    auto setSize(lib7z::UInt64 size) -> VoidResult override { return _out.setSize(size); }
    auto flush() -> VoidResult override { return _out.flush(); }
};

class CreateCallback : public lib7z::archive::IArchiveUpdateCallback {
    const std::vector<InputFile>& _files;
    std::shared_ptr<CreateProgress> _progress;
    std::vector<uint64_t> _ends;
    uint64_t _offset;
    bool _finalOutput, _countItems;

    auto updateTotals(const lib7z::UInt64* input, const lib7z::UInt64* output) -> void {
        auto& info = _progress->state.info;
        if (input && *input != lib7z::UInt64(-1)) {
            const auto processed = std::min<uint64_t>(*input, info.phaseBytesExpected);
            info.totalBytesProcessed = std::max(info.totalBytesProcessed, _offset + processed);
            if (info.phase == ProgressPhase::Encoding)
                info.totalBytesEncoded = std::max(info.totalBytesEncoded, processed);
        }
        if (output && *output != lib7z::UInt64(-1))
            info.totalBytesCompressed = std::max<uint64_t>(info.totalBytesCompressed, *output);
    }

    auto updateItem(size_t index, uint64_t processed) -> void {
        auto& info = _progress->state.info;
        const auto& file = _files[index];
        info.currentItem = file.name;
        info.currentItemBytes = std::min(processed, file.size);
        info.currentItemTotalBytes = file.size;
    }

  public:
    CreateCallback(const std::vector<InputFile>& files, std::shared_ptr<CreateProgress> progress, ProgressPhase phase,
                   uint64_t offset, bool finalOutput)
        : _files(files),
          _progress(std::move(progress)),
          _offset(offset),
          _finalOutput(finalOutput),
          _countItems(_progress->state.info.phase != ProgressPhase::Packing) {
        uint64_t total = 0;
        _ends.reserve(files.size());
        for (const auto& file : files) {
            total += file.size;
            _ends.push_back(total);
        }
        auto& info = _progress->state.info;
        info.phase = phase;
        info.phaseBytesExpected = total;
        info.phaseBytesWritten = 0;
        _progress->written = 0;
        info.currentItem = files.front().name;
        info.currentItemBytes = 0;
        info.currentItemTotalBytes = files.front().size;
    }

    auto report() -> VoidResult {
        auto& info = _progress->state.info;
        info.totalBytesRead = _progress->read;
        info.phaseBytesWritten = _progress->written;
        if (_finalOutput)
            info.totalBytesWritten = _progress->written;
        auto result = _progress->state.report();
        if (!result)
            _progress->cancelled = true;
        return result;
    }

    auto onProgress(const lib7z::UInt64* input, const lib7z::UInt64* output) -> bool override {
        updateTotals(input, output);
        if (input && *input != lib7z::UInt64(-1)) {
            auto& info = _progress->state.info;
            const auto processed = info.totalBytesProcessed - _offset;
            const auto end = std::upper_bound(_ends.begin(), _ends.end(), processed);
            const auto index = std::min(static_cast<size_t>(end - _ends.begin()), _files.size() - 1);
            updateItem(index, processed - (index ? _ends[index - 1] : 0));
            if (_countItems)
                info.completedItems = index;
        }
        return report().has_value();
    }

    auto onItemProgress(lib7z::UInt32 index, lib7z::UInt64 itemBytes, lib7z::UInt32 completedItems, lib7z::UInt64 input,
                        lib7z::UInt64 output) -> bool override {
        updateTotals(&input, &output);
        updateItem(index, itemBytes);
        _progress->state.info.completedItems = completedItems;
        return report().has_value();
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
        if (_files[index].isDir)
            return {};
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

    auto getArchiveSize(lib7z::UInt32 index, lib7z::UInt64* size) -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
        *size = _files[index].size;
        return {};
    }

    auto getArchiveMTime(lib7z::UInt32 index, lib7z::FileTime* modified) -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
#ifdef _WIN32
        const HANDLE file = CreateFileW(
            _files[index].path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, _files[index].isDir ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL, nullptr);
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
        if (result != 0)
            return ErrorCode::DataError;
        return report();
    }
};

class TemporaryArchive {
  public:
    std::vector<fs::path> paths;
    bool owned = false;
    ~TemporaryArchive() {
        if (owned) {
            std::error_code ignored;
            for (const auto& path : paths)
                fs::remove(path, ignored);
        }
    }
};

auto partSuffix(size_t index) -> std::string {
    auto s = std::to_string(index);
    if (s.size() < 3)
        s.insert(0, 3 - s.size(), '0');
    return s;
}

auto isVolumeOf(const fs::path& file, const fs::path& target) -> bool {
    if (file.parent_path() != target.parent_path())
        return false;
    const auto base = target.filename().u8string() + ".";
    const auto name = file.filename().u8string();
    if (name.size() < base.size() + 3 || name.compare(0, base.size(), base) != 0)
        return false;
    return std::all_of(name.begin() + static_cast<std::ptrdiff_t>(base.size()), name.end(),
                       [](unsigned char c) { return std::isdigit(c) != 0; });
}

auto moveFileReplace(const fs::path& src, const fs::path& dst) -> VoidResult {
#ifdef _WIN32
    if (!MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return ErrorCode::WriteError;
#else
    std::error_code error;
    fs::rename(src, dst, error);
    if (error)
        return ErrorCode::WriteError;
#endif
    return {};
}

class SplittingOutput : public lib7z::io::RandomAccessWriter {
    fs::path _directory;
    std::string _prefix;
    uint64_t _volumeSize;
    TemporaryArchive& _temps;
    lib7z::io::FileOutStream _current;
    uint64_t _position = 0, _length = 0;

    auto openNextVolume() -> VoidResult {
        if (_current.isOpen()) {
            Z7_TRY(_current.flush());
            _current.close();
        }
        const auto partPath = _directory / (_prefix + "." + partSuffix(_temps.paths.size() + 1) + ".tmp");
        Z7_TRY(_current.createNew(partPath.u8string().c_str()));
        _temps.paths.push_back(partPath);
        _temps.owned = true;
        return {};
    }

  public:
    SplittingOutput(fs::path directory, std::string prefix, uint64_t volumeSize, TemporaryArchive& temps)
        : _directory(std::move(directory)), _prefix(std::move(prefix)), _volumeSize(volumeSize), _temps(temps) {}

    auto write(const lib7z::Byte* data, lib7z::SizeT size) -> Result<lib7z::SizeT> override {
        lib7z::SizeT written = 0;
        while (written < size) {
            const auto part = _position / _volumeSize;
            const auto offset = _position % _volumeSize;
            const auto room = static_cast<lib7z::SizeT>(std::min<uint64_t>(_volumeSize - offset, size - written));
            if (part == _temps.paths.size())
                Z7_TRY(openNextVolume());

            if (_position == _length) {
                Z7_TRY(_current.writeExact(data + written, room));
            } else if (part + 1 == _temps.paths.size()) {
                auto position = _current.seek(static_cast<lib7z::Int64>(offset), lib7z::io::SeekOrigin::Set);
                if (!position)
                    return position.error();
                Z7_TRY(_current.writeExact(data + written, room));
                const auto end = std::max(_length - part * _volumeSize, offset + room);
                position = _current.seek(static_cast<lib7z::Int64>(end), lib7z::io::SeekOrigin::Set);
                if (!position)
                    return position.error();
            } else {
                lib7z::io::FileOutStream previous;
                Z7_TRY(previous.openExisting(_temps.paths[part].u8string().c_str()));
                auto position = previous.seek(static_cast<lib7z::Int64>(offset), lib7z::io::SeekOrigin::Set);
                if (!position)
                    return position.error();
                Z7_TRY(previous.writeExact(data + written, room));
            }
            written += room;
            _position += room;
            _length = std::max(_length, _position);
        }
        return written;
    }

    auto seek(lib7z::Int64 offset, lib7z::io::SeekOrigin origin) -> Result<lib7z::UInt64> override {
        using lib7z::io::SeekOrigin;
        const uint64_t base = origin == SeekOrigin::Set ? 0 : origin == SeekOrigin::Cur ? _position : _length;
        const uint64_t position = base + static_cast<uint64_t>(offset);
        if (position > _length)
            return ErrorCode::InvalidArg;
        return _position = position;
    }

    auto setSize(lib7z::UInt64 size) -> VoidResult override {
        return size == _length ? VoidResult{} : VoidResult{ErrorCode::NotImplemented};
    }

    auto finalize() -> VoidResult {
        if (_temps.paths.empty())
            Z7_TRY(openNextVolume());
        Z7_TRY(_current.flush());
        _current.close();
        return {};
    }
};

auto temporaryPrefix() -> std::string {
    static std::atomic<lib7z::UInt64> sequence{0};
    std::random_device random;
    return ".mlib7z-create-" + std::to_string(random()) + "-" + std::to_string(sequence.fetch_add(1));
}

auto createTemporaryOutput(const fs::path& directory, TemporaryArchive& temporary, lib7z::io::FileOutStream& output)
    -> VoidResult {
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        auto path = directory / (temporaryPrefix() + ".tmp");
        auto created = output.createNew(path.u8string().c_str());
        if (created) {
            temporary.paths.push_back(std::move(path));
            temporary.owned = true;
            return {};
        }
        if (!fs::exists(path))
            return created.error();
    }
    return ErrorCode::WriteError;
}

auto writeArchive(lib7z::archive::ArchiveWriter& writer, lib7z::io::RandomAccessWriter& output,
                  const std::vector<InputFile>& files, const std::shared_ptr<CreateProgress>& progress,
                  ProgressPhase phase, uint64_t offset, bool finalOutput) -> VoidResult {
    CreateCallback callback(files, progress, phase, offset, finalOutput);
    Z7_TRY(callback.report());
    auto result = writer.updateItems(std::make_unique<ProgressOutput>(output, *progress),
                                     static_cast<lib7z::UInt32>(files.size()), &callback);
    if (progress->state.error() != ErrorCode::Ok)
        return progress->state.error();
    Z7_TRY(result);
    return callback.report();
}

auto createArchive(const fs::path& archivePath, const std::vector<fs::path>& paths, const CreateOptions& options)
    -> VoidResult {
    if (archivePath.empty() || paths.empty() || options.compressionLevel < -1 || options.compressionLevel > 9)
        return ErrorCode::InvalidArg;

    TemporaryArchive temporary;
    auto& registry = lib7z::core::ArchiveRegistry::instance();
    std::unique_ptr<lib7z::archive::ArchiveWriter> writer;
    auto format = lower(options.format);
    if (format.empty()) {
        const auto name = lower(archivePath.filename().u8string());
        for (const auto suffix : {"tar.gz", "tar.bz2", "tar.xz"}) {
            const std::string extension = std::string(".") + suffix;
            if (name.size() >= extension.size() &&
                name.compare(name.size() - extension.size(), extension.size(), extension) == 0) {
                format = suffix;
                break;
            }
        }
    }
    const bool wrapTar = format == "tar.gz" || format == "tar.bz2" || format == "tar.xz";
    if (!format.empty()) {
        if (format == "gz" || format == "tar.gz")
            format = "gzip";
        if (format == "bz2" || format == "tar.bz2")
            format = "bzip2";
        if (format == "tar.xz")
            format = "xz";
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
        if (entry && entry->createWriter && commonFormat(lower(entry->info.name))) {
            writer = entry->createWriter();
            format = lower(entry->info.name);
        }
    }
    if (!writer)
        return ErrorCode::Unsupported;

    const bool singleStream = !wrapTar && (format == "gzip" || format == "bzip2" || format == "xz");
    const bool collectEmptyDirs = wrapTar || format == "tar";
    const auto target = fs::absolute(archivePath).lexically_normal();
    const bool targetExists = fs::exists(target);
    const auto base = options.baseDir.empty() ? fs::path{} : fs::absolute(options.baseDir).lexically_normal();
    std::vector<InputFile> files;
    auto collect = [&](const fs::path& file, const fs::path& root, bool isDir) -> VoidResult {
        if (file == target || (targetExists && fs::equivalent(file, target)))
            return {};
        if (options.volumeSize > 0 && isVolumeOf(file, target))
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
        auto archiveName = safe.generic_u8string();
        if (isDir && !archiveName.empty() && archiveName.back() != '/')
            archiveName.push_back('/');
        files.push_back({file, std::move(archiveName), isDir ? 0 : fs::file_size(file), isDir});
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
            if (singleStream)
                return ErrorCode::InvalidArg;
            if (collectEmptyDirs && fs::is_empty(source)) {
                Z7_TRY(collect(source, root, true));
                continue;
            }
            for (const auto& entry : fs::recursive_directory_iterator(source)) {
                if (entry.is_regular_file())
                    Z7_TRY(collect(entry.path(), root, false));
                else if (collectEmptyDirs && entry.is_directory() && fs::is_empty(entry.path()))
                    Z7_TRY(collect(entry.path(), root, true));
            }
        } else if (fs::is_regular_file(source)) {
            Z7_TRY(collect(source, root, false));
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
    if (options.solidBlockSize && format == "7z") {
        names.emplace_back("solidBlockSize");
        values.emplace_back(*options.solidBlockSize);
    }
    if (options.threads && (format == "7z" || format == "zip")) {
        names.emplace_back("threads");
        values.emplace_back(options.threads);
    }
    if (options.dictionarySize && format == "7z") {
        names.emplace_back("dictionarySize");
        values.emplace_back(options.dictionarySize);
    }
    if (!options.filenameEncoding.empty() && format == "zip") {
        names.emplace_back("filenameEncoding");
        values.emplace_back(options.filenameEncoding);
    }
    Z7_TRY(writer->setProperties(names.data(), values.data(), static_cast<lib7z::UInt32>(names.size())));

    auto progress = std::make_shared<CreateProgress>(options.onProgress);
    auto& info = progress->state.info;
    info.totalItems = files.size();
    uint64_t sourceSize = 0, tarSize = wrapTar ? 1024 : 0;
    for (const auto& file : files) {
        sourceSize += file.size;
        if (wrapTar)
            tarSize += lib7z::archive::tarEntrySize(file.name, file.size);
    }
    info.totalBytesExpected = sourceSize + tarSize;

    TemporaryArchive tarFile;
    if (wrapTar) {
        auto tar = registry.createWriter("Tar");
        if (!tar)
            return ErrorCode::Unsupported;
        lib7z::io::FileOutStream intermediate;
        Z7_TRY(createTemporaryOutput(target.parent_path(), tarFile, intermediate));
        Z7_TRY(writeArchive(*tar, intermediate, files, progress, ProgressPhase::Packing, 0, false));
        Z7_TRY(intermediate.flush());
        intermediate.close();
        info.completedItems = info.totalItems;
        files = {{tarFile.paths.front(), target.stem().u8string(), progress->written}};
    }

    const auto phase = format == "tar" ? ProgressPhase::Packing : ProgressPhase::Encoding;
    const uint64_t offset = wrapTar ? sourceSize : 0;
    if (options.volumeSize > 0) {
        SplittingOutput output(target.parent_path(), temporaryPrefix(), options.volumeSize, temporary);
        Z7_TRY(writeArchive(*writer, output, files, progress, phase, offset, true));
        Z7_TRY(output.finalize());
        for (size_t i = 0; i < temporary.paths.size(); ++i) {
            const auto dest = fs::u8path(target.u8string() + "." + partSuffix(i + 1));
            Z7_TRY(moveFileReplace(temporary.paths[i], dest));
            temporary.paths[i].clear();
        }
    } else {
        lib7z::io::FileOutStream output;
        Z7_TRY(createTemporaryOutput(target.parent_path(), temporary, output));
        Z7_TRY(writeArchive(*writer, output, files, progress, phase, offset, true));
        Z7_TRY(output.flush());
        output.close();
        Z7_TRY(moveFileReplace(temporary.paths.front(), target));
    }
    temporary.owned = false;
    info.phase = ProgressPhase::Completed;
    info.totalBytesProcessed = info.totalBytesExpected;
    info.currentItemBytes = info.currentItemTotalBytes;
    info.completedItems = info.totalItems;
    (void)progress->state.report();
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
