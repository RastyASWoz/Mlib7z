#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"

#include "RawArchiveUpdate.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <limits>
#include <map>
#include <new>
#include <random>
#include <set>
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

auto isSingleStream(const std::string& name) -> bool {
    return name == "gzip" || name == "gz" || name == "bzip2" || name == "bz2" || name == "xz" || name == "zstd" ||
           name == "z";
}

struct InputFile {
    fs::path path;
    std::string name;
    bool isDir = false;
    size_t rawIndex = SIZE_MAX;
    bool renamed = false;
    uint64_t size = 0;
};

class UpdateCallback : public lib7z::archive::IArchiveUpdateCallback {
    std::vector<InputFile>& _files;
    ProgressCallback _progress;
    ProgressInfo _info;

  public:
    explicit UpdateCallback(std::vector<InputFile>& files, ProgressCallback progress)
        : _files(files), _progress(std::move(progress)) {
        _info.totalItems = files.size();
        _info.phase = ProgressPhase::Encoding;
        for (auto& file : _files) {
            std::error_code ec;
            if (!file.isDir) {
                auto n = fs::file_size(file.path, ec);
                if (!ec) {
                    file.size = n;
                    _info.totalBytesExpected += n;
                }
            }
        }
    }
    auto onProgress(const lib7z::UInt64* in, const lib7z::UInt64* out) -> bool override {
        if (in)
            _info.totalBytesProcessed = _info.totalBytesRead = _info.totalBytesEncoded = *in;
        if (out)
            _info.totalBytesWritten = _info.totalBytesCompressed = *out;
        return !_progress || _progress(_info);
    }
    auto onItemProgress(lib7z::UInt32 index, lib7z::UInt64 bytes, lib7z::UInt32 completed, lib7z::UInt64 in,
                        lib7z::UInt64 out) -> bool override {
        if (index < _files.size()) {
            _info.currentItem = _files[index].name;
            getArchiveSize(index, &_info.currentItemTotalBytes);
        }
        _info.currentItemBytes = bytes;
        _info.completedItems = completed;
        return onProgress(&in, &out);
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
        auto stream = std::make_unique<lib7z::io::FileInStream>();
        Z7_TRY(stream->open(_files[index].path.u8string().c_str()));
        _info.currentItem = _files[index].name;
        if (_progress && !_progress(_info))
            return ErrorCode::ProgressAbort;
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
        *size = _files[index].isDir ? 0 : _files[index].size;
        return {};
    }

    auto getArchiveMTime(lib7z::UInt32 index, lib7z::FileTime* modified) -> VoidResult override {
        if (index >= _files.size())
            return ErrorCode::InvalidArg;
#ifdef _WIN32
        WIN32_FILE_ATTRIBUTE_DATA attrs{};
        if (!GetFileAttributesExW(_files[index].path.c_str(), GetFileExInfoStandard, &attrs))
            return ErrorCode::ReadError;
        const auto converted = lib7z::time::fromNtfs(
            (static_cast<lib7z::UInt64>(attrs.ftLastWriteTime.dwHighDateTime) << 32) |
            attrs.ftLastWriteTime.dwLowDateTime);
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
        ++_info.completedItems;
        if (_progress && !_progress(_info))
            return ErrorCode::ProgressAbort;
        return result == 0 ? VoidResult{} : VoidResult{ErrorCode::DataError};
    }
};

auto normalizeName(std::string name) -> std::string {
    std::replace(name.begin(), name.end(), '\\', '/');
    while (!name.empty() && name.back() == '/')
        name.pop_back();
    return name;
}

auto validEntryName(const std::string& name) -> bool {
    if (name.empty() || name.find('\0') != std::string::npos || name.find(':') != std::string::npos)
        return false;
    const auto path = fs::u8path(name);
    if (path.has_root_path())
        return false;
    for (const auto& part : path)
        if (part == ".." || part == ".")
            return false;
    return true;
}

auto canonicalName(const std::string& name) -> std::string {
    return fs::u8path(name).lexically_normal().generic_u8string();
}

// Use Windows' ordinal Unicode comparison, including non-ASCII filenames.
struct NameLess {
    static auto isAscii(const std::string& s) noexcept -> bool {
        for (unsigned char c : s)
            if (c >= 0x80)
                return false;
        return true;
    }
    auto operator()(const std::string& left, const std::string& right) const -> bool {
#ifdef _WIN32
        if (isAscii(left) && isAscii(right)) {
            const size_t n = std::min(left.size(), right.size());
            for (size_t i = 0; i < n; ++i) {
                unsigned char a = static_cast<unsigned char>(left[i]);
                unsigned char b = static_cast<unsigned char>(right[i]);
                if (a >= 'a' && a <= 'z')
                    a = static_cast<unsigned char>(a - ('a' - 'A'));
                if (b >= 'a' && b <= 'z')
                    b = static_cast<unsigned char>(b - ('a' - 'A'));
                if (a != b)
                    return a < b;
            }
            return left.size() < right.size();
        }
        const auto a = fs::u8path(left).wstring(), b = fs::u8path(right).wstring();
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
#else
        return left < right;
#endif
    }
};

auto wildcardMatch(const std::string& name, const std::string& pattern) -> bool {
    size_t n = 0, p = 0, star = std::string::npos, retry = 0;
    while (n < name.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == name[n])) {
            ++n;
            ++p;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            retry = n;
        } else if (star != std::string::npos) {
            p = star + 1;
            n = ++retry;
        } else
            return false;
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}

auto matches(const std::string& name, const std::string& pattern) -> bool {
    if (name == pattern || name.rfind(pattern + "/", 0) == 0)
        return true;
    if (pattern.find_first_of("*?") == std::string::npos)
        return false;
    if (wildcardMatch(name, pattern))
        return true;
    if (pattern.find('/') == std::string::npos) {
        const auto slash = name.rfind('/');
        return wildcardMatch(slash == std::string::npos ? name : name.substr(slash + 1), pattern);
    }
    return false;
}

class UpdateWorkspace {
    fs::path _path;

  public:
    UpdateWorkspace() = default;
    UpdateWorkspace(const UpdateWorkspace&) = delete;
    auto operator=(const UpdateWorkspace&) -> UpdateWorkspace& = delete;
    ~UpdateWorkspace() {
        std::error_code ignored;
        if (!_path.empty())
            fs::remove_all(_path, ignored);
    }
    auto create(const fs::path& parent) -> VoidResult {
        static std::atomic<lib7z::UInt64> sequence{0};
        std::random_device random;
        for (unsigned attempt = 0; attempt < 64; ++attempt) {
            auto candidate =
                parent / (".mlib7z-update-" + std::to_string(random()) + "-" + std::to_string(sequence.fetch_add(1)));
            std::error_code error;
            if (fs::create_directory(candidate, error)) {
                _path = std::move(candidate);
#ifndef _WIN32
                fs::permissions(_path, fs::perms::owner_all, fs::perm_options::replace, error);
                if (error)
                    return ErrorCode::WriteError;
#endif
                return {};
            }
            if (error && error != std::errc::file_exists)
                return ErrorCode::WriteError;
        }
        return ErrorCode::WriteError;
    }
    auto path() const -> const fs::path& { return _path; }
};

// Every public result-returning entry point translates allocation and I/O exceptions.
template <class Action>
auto guarded(Action&& action) -> VoidResult {
    try {
        return action();
    } catch (const std::bad_alloc&) { return ErrorCode::OutOfMemory; } catch (const fs::filesystem_error&) {
        return ErrorCode::ReadError;
    } catch (...) { return ErrorCode::Fail; }
}
} // namespace

struct ArchiveTransaction::Impl {
    enum class Kind { Add, Delete, DeleteExact, Rename };
    struct Operation {
        Kind kind;
        fs::path source;
        std::string name, destination;
    };
    fs::path archivePath;
    CreateOptions options;
    std::vector<Operation> operations;
    ErrorCode pendingError = ErrorCode::Ok;
    bool finished = false;

    Impl(const fs::path& path, const CreateOptions& opts) : archivePath(path), options(opts) {}

    auto queue(Kind kind, const fs::path& source, const std::string& name, const std::string& destination = "")
        -> VoidResult {
        if (finished)
            return ErrorCode::InvalidArg;
        if (pendingError != ErrorCode::Ok)
            return pendingError;
        auto result = guarded([&]() -> VoidResult {
            auto normalized = normalizeName(name), renamed = normalizeName(destination);
            if (!validEntryName(normalized) || (kind == Kind::Rename && !validEntryName(renamed)))
                return ErrorCode::InvalidArg;
            if (kind == Kind::Add && source.empty())
                return ErrorCode::InvalidArg;
            operations.push_back({kind, source, canonicalName(normalized),
                                  kind == Kind::Rename ? canonicalName(renamed) : std::string{}});
            return {};
        });
        if (!result)
            pendingError = result.error();
        return result;
    }

    auto execute(bool allowRaw = true) -> VoidResult {
        if (pendingError != ErrorCode::Ok)
            return pendingError;
        if (archivePath.empty() || options.compressionLevel < -1 || options.compressionLevel > 9)
            return ErrorCode::InvalidArg;

        if (options.volumeSize)
            return ErrorCode::Unsupported;
        ProgressInfo initial;
        initial.phase = ProgressPhase::Reading;
        if (options.onProgress && !options.onProgress(initial))
            return ErrorCode::ProgressAbort;
        const auto target = fs::absolute(archivePath).lexically_normal();
        auto& registry = lib7z::core::ArchiveRegistry::instance();
        const lib7z::core::ArchiveHandlerEntry* entry = nullptr;
        if (options.format.empty()) {
            auto extension = lower(target.extension().u8string());
            if (!extension.empty())
                extension.erase(0, 1);
            entry = registry.findWriterByExtension(extension);
        } else {
            auto format = lower(options.format);
            if (format == "gz")
                format = "gzip";
            if (format == "bz2")
                format = "bzip2";
            for (size_t i = 0; i < registry.formatCount(); ++i) {
                if (lower(registry.formatInfo(i).name) == format) {
                    entry = registry.findByName(registry.formatInfo(i).name);
                    break;
                }
            }
        }
        if (!entry || !entry->createWriter)
            return ErrorCode::Unsupported;
        const auto format = lower(entry->info.name);
        const bool existing = fs::exists(target);
        if (existing && (format == "rpm" || format == "apm" || format == "swf" || format == "swfc" ||
                         format == "macho" || format == "mub"))
            return ErrorCode::Unsupported;
        const bool seven = format == "7z", zip = format == "zip";
        if ((!options.method.empty() && !seven && !zip) || (options.solid && !seven) ||
            (options.headerEncryption && !seven) || (options.encryptionMethod && !zip) ||
            (options.encryptionMethod && options.password.empty()) || (!options.password.empty() && !seven && !zip))
            return ErrorCode::InvalidArg;

        UpdateWorkspace workspace;
        auto writer = entry->createWriter();
        if (!writer)
            return ErrorCode::Unsupported;
        std::unique_ptr<Archive> archive;
        bool hiddenNames = false;
        if (existing) {
            // Probe metadata before supplying the password to preserve 7z HE.
            auto opened = Archive::openLocked(target, entry->info.name);
            if (!opened)
                return opened.error();
            archive = std::move(*opened);
            hiddenNames = archive->isHeaderEncrypted();
            if (hiddenNames) {
                if (options.password.empty())
                    return ErrorCode::PasswordRequired;
                Z7_TRY(archive->unlock(options.password));
            } else if (!options.password.empty()) {
                archive.reset();
                opened = Archive::open(target, options.password, entry->info.name);
                if (!opened)
                    return opened.error();
                archive = std::move(*opened);
            }
        } else {
            const auto add = std::find_if(operations.begin(), operations.end(),
                                          [](const Operation& op) { return op.kind == Kind::Add; });
            if (add == operations.end())
                return ErrorCode::FileNotFound;
        }

        if (archive && !options.filenameEncoding.empty())
            Z7_TRY(archive->setEncoding(options.filenameEncoding));
        rawupdate::Source raw;
        bool direct = allowRaw && archive && (zip || format == "tar") && raw.load(target, zip, options.onProgress) &&
                      raw.records.size() == archive->count();
        if (raw.cancelled)
            return ErrorCode::ProgressAbort;
        // TAR renames use the metadata-aware rebuild (long names, PAX and link targets).
        if (!zip && std::any_of(operations.begin(), operations.end(),
                                [](const Operation& op) { return op.kind == Kind::Rename; }))
            direct = false;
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
        if (options.encryptionMethod) {
            names.emplace_back("encryption");
            values.emplace_back(*options.encryptionMethod);
        }
        if (hiddenNames || options.headerEncryption) {
            names.emplace_back("he");
            values.emplace_back(options.headerEncryption.value_or(hiddenNames));
        }
        if (options.threads && (seven || zip || format == "gzip")) {
            names.emplace_back("threads");
            values.emplace_back(options.threads);
        }
        Z7_TRY(writer->setProperties(names.data(), values.data(), static_cast<lib7z::UInt32>(names.size())));

        Z7_TRY(workspace.create(target.parent_path()));
        const auto extracted = workspace.path() / "contents";
        std::vector<InputFile> files;
        if (archive) {
            // Validate original names before extraction can merge filesystem aliases.
            std::set<std::string, NameLess> originals;
            const bool addingWithoutPassword =
                options.password.empty() && std::any_of(operations.begin(), operations.end(),
                                                        [](const Operation& op) { return op.kind == Kind::Add; });
            for (size_t i = 0; i < archive->count(); ++i) {
                auto item = archive->item(i);
                if (!item)
                    return item.error();
                // Deleting/renaming ciphertext needs no key. New entries must not
                // silently lose encryption when the caller has not supplied one.
                if (addingWithoutPassword && item->encrypted)
                    return ErrorCode::PasswordRequired;
                auto original = normalizeName(item->name);
                if (!validEntryName(original))
                    return ErrorCode::InvalidArg;
                original = canonicalName(original);
                if (!originals.insert(original).second)
                    return ErrorCode::InvalidArg;
                std::string name = original;
                bool deleted = false, renamed = false;
                for (const auto& op : operations) {
                    if ((op.kind == Kind::Delete && matches(original, op.name)) ||
                        (op.kind == Kind::DeleteExact &&
                         (original == op.name || original.rfind(op.name + "/", 0) == 0))) {
                        deleted = true;
                        break;
                    }
                    if (op.kind == Kind::Rename && !renamed &&
                        (original == op.name || original.rfind(op.name + "/", 0) == 0)) {
                        name = op.destination + original.substr(op.name.size());
                        renamed = true;
                    }
                }
                if (deleted)
                    continue;
                if (!validEntryName(name))
                    return ErrorCode::InvalidArg;
                files.push_back({extracted / fs::u8path(original), canonicalName(name), item->isDir, i, renamed});
            }
            if (!direct) {
                ExtractOptions extract;
                extract.onProgress = options.onProgress;
                Z7_TRY(archive->extractAll(extracted, extract));
            }
        }
        // Check rename collisions before additions can replace existing files.
        std::map<std::string, size_t, NameLess> destinations;
        for (size_t idx = 0; idx < files.size(); ++idx)
            if (!destinations.emplace(files[idx].name, idx).second)
                return ErrorCode::InvalidArg;
        for (const auto& op : operations) {
            if (op.kind != Kind::Add)
                continue;
            const auto source = fs::absolute(op.source).lexically_normal();
            std::error_code statusEc;
            const auto st = fs::status(source, statusEc);
            if (statusEc || !fs::exists(st))
                return ErrorCode::FileNotFound;
            const bool directory = fs::is_directory(st);
            if (!directory && !fs::is_regular_file(st))
                return ErrorCode::InvalidArg;
            const auto it = destinations.find(op.name);
            if (it == destinations.end()) {
                destinations.emplace(op.name, files.size());
                files.push_back({source, op.name, directory});
            } else {
                files[it->second] = {source, op.name, directory};
            }
        }
        // A regular file may not also be a parent directory of another entry.
        std::set<std::string, NameLess> regularFiles;
        for (const auto& file : files) {
            if (!file.isDir)
                regularFiles.insert(file.name);
        }
        for (const auto& file : files) {
            for (auto parent = fs::u8path(file.name).parent_path(); !parent.empty(); parent = parent.parent_path())
                if (regularFiles.count(parent.generic_u8string()))
                    return ErrorCode::InvalidArg;
        }
        if (files.size() > std::numeric_limits<lib7z::UInt32>::max())
            return ErrorCode::InvalidArg;
        if (isSingleStream(format) && (files.size() != 1 || files.front().isDir))
            return ErrorCode::InvalidArg;

        const auto staged = workspace.path() / "archive.tmp";
        ProgressInfo ready;
        if (direct) {
            const auto copied = [&]() -> VoidResult {
                std::vector<InputFile> additions;
                for (const auto& file : files)
                    if (file.rawIndex == SIZE_MAX)
                        additions.push_back(file);
                rawupdate::Source added;
                if (!additions.empty()) {
                    const auto addedPath = workspace.path() / "added.tmp";
                    auto output = std::make_unique<lib7z::io::FileOutStream>();
                    Z7_TRY(output->createNew(addedPath.u8string().c_str()));
                    UpdateCallback callback(additions, options.onProgress);
                    Z7_TRY(writer->updateItems(std::move(output), static_cast<lib7z::UInt32>(additions.size()),
                                               &callback));
                    writer.reset();
                    if (!added.load(addedPath, zip) || added.records.size() != additions.size())
                        return ErrorCode::DataError;
                }
                rawupdate::Output output(options.onProgress);
                output.info.totalItems = files.size();
                // Added records are indexed in the order sent to the writer.
                output.info.totalBytesExpected = raw.prefix;
                size_t n = 0;
                for (const auto& file : files)
                    output.info.totalBytesExpected +=
                        file.rawIndex == SIZE_MAX ? added.records[n++].length : raw.records[file.rawIndex].length;
                output.info.phaseBytesExpected = output.info.totalBytesExpected;
                Z7_TRY(output.stream.createNew(staged.u8string().c_str()));
                if (zip && raw.prefix)
                    Z7_TRY(output.copy(raw, 0, raw.prefix));
                n = 0;
                for (const auto& file : files) {
                    const bool fresh = file.rawIndex == SIZE_MAX;
                    Z7_TRY(output.item(fresh ? added : raw, fresh ? n++ : file.rawIndex, file.name,
                                       !fresh && file.renamed, file.isDir, zip));
                }
                Z7_TRY(output.finish(zip, raw.comment));
                ready = output.info;
                return {};
            }();
            if (!copied) {
                if (copied.error() != ErrorCode::Unsupported && copied.error() != ErrorCode::DataError)
                    return copied.error();
                // An unusual local extra field or output Zip64 expansion can still
                // make a validated directory unsuitable for copying. Rebuild safely.
                writer.reset();
                archive.reset();
                raw.stream.close();
                return execute(false);
            }
        } else {
            auto output = std::make_unique<lib7z::io::FileOutStream>();
            Z7_TRY(output->createNew(staged.u8string().c_str()));
            UpdateCallback callback(files, options.onProgress);
            Z7_TRY(writer->updateItems(std::move(output), static_cast<lib7z::UInt32>(files.size()), &callback));
        }
        ready.phase = ProgressPhase::Writing;
        ready.completedItems = ready.totalItems = files.size();
        if (options.onProgress && !options.onProgress(ready))
            return ErrorCode::ProgressAbort;
        // Release readers, writers and their streams before the atomic move.
        writer.reset();
        archive.reset();
        raw.stream.close();
#ifdef _WIN32
        if (!MoveFileExW(staged.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return ErrorCode::WriteError;
#else
        std::error_code error;
        fs::rename(staged, target, error);
        if (error)
            return ErrorCode::WriteError;
#endif
        ready.phase = ProgressPhase::Completed;
        if (options.onProgress)
            options.onProgress(ready);
        return {};
    }
};

ArchiveTransaction::ArchiveTransaction(const fs::path& archivePath, const CreateOptions& options)
    : _impl(std::make_unique<Impl>(archivePath, options)) {}
ArchiveTransaction::~ArchiveTransaction() = default;
ArchiveTransaction::ArchiveTransaction(ArchiveTransaction&&) noexcept = default;
auto ArchiveTransaction::operator=(ArchiveTransaction&&) noexcept -> ArchiveTransaction& = default;

auto ArchiveTransaction::addFile(const fs::path& sourcePath, const std::string& entryName) -> VoidResult {
    if (!_impl)
        return ErrorCode::InvalidArg;
    auto result = guarded([&]() -> VoidResult {
        return _impl->queue(Impl::Kind::Add, sourcePath,
                            entryName.empty() ? sourcePath.filename().u8string() : entryName);
    });
    if (!result)
        _impl->pendingError = result.error();
    return result;
}

auto ArchiveTransaction::remove(const std::string& pattern) -> VoidResult {
    return _impl ? _impl->queue(Impl::Kind::Delete, {}, pattern) : VoidResult{ErrorCode::InvalidArg};
}

auto ArchiveTransaction::removeExact(const std::string& path) -> VoidResult {
    return _impl ? _impl->queue(Impl::Kind::DeleteExact, {}, path) : VoidResult{ErrorCode::InvalidArg};
}

auto ArchiveTransaction::rename(const std::string& oldName, const std::string& newName) -> VoidResult {
    return _impl ? _impl->queue(Impl::Kind::Rename, {}, oldName, newName) : VoidResult{ErrorCode::InvalidArg};
}

auto ArchiveTransaction::commit() -> VoidResult {
    if (!_impl || _impl->finished)
        return ErrorCode::InvalidArg;
    _impl->finished = true;
    return guarded([&] { return _impl->execute(); });
}

void ArchiveTransaction::abort() {
    _impl.reset();
}

auto Archive::addFiles(const fs::path& archivePath, const std::vector<std::pair<fs::path, std::string>>& items,
                       const CreateOptions& options) -> VoidResult {
    return guarded([&]() -> VoidResult {
        ArchiveTransaction transaction(archivePath, options);
        for (const auto& item : items)
            Z7_TRY(transaction.addFile(item.first, item.second));
        return transaction.commit();
    });
}

auto Archive::removeFiles(const fs::path& archivePath, const std::vector<std::string>& patterns,
                          const CreateOptions& options) -> VoidResult {
    return guarded([&]() -> VoidResult {
        ArchiveTransaction transaction(archivePath, options);
        for (const auto& pattern : patterns)
            Z7_TRY(transaction.remove(pattern));
        return transaction.commit();
    });
}

auto Archive::renameFiles(const fs::path& archivePath, const std::vector<std::pair<std::string, std::string>>& renames,
                          const CreateOptions& options) -> VoidResult {
    return guarded([&]() -> VoidResult {
        ArchiveTransaction transaction(archivePath, options);
        for (const auto& rename : renames)
            Z7_TRY(transaction.rename(rename.first, rename.second));
        return transaction.commit();
    });
}
} // namespace mlib7z
