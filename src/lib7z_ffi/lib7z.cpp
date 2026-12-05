// lib7z.cpp — C ABI implementation wrapping lib7z_core

#include "lib7z/ffi/lib7z.h"

#include "lib7z/archive/Archive.h"
#include "lib7z/archive/VolumeResolver.h"
#include "lib7z/codec/Coder.h"
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/error.h"
#include "lib7z/io/FileStream.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/time/FileTime.h"
#include "lib7z/types.h"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace lib7z;

// ====================================================================
// Handle definitions
// ====================================================================
struct lib7z_reader_s {
    std::unique_ptr<mlib7z::Archive> facade;
};
struct FfiWriteItem {
    std::string name;
    std::optional<std::string> sourcePath;
    std::vector<Byte> data;
};
struct lib7z_writer_s {
    std::unique_ptr<archive::ArchiveWriter> writer;
    std::string outputPath;
    std::vector<FfiWriteItem> items;
    bool finished = false;
};
struct lib7z_codec_s {
    std::unique_ptr<codec::ICoder> impl;
};

struct mlib7z_transaction_s {
    std::unique_ptr<mlib7z::ArchiveTransaction> transaction;
};

struct mlib7z_archive_s {
    std::unique_ptr<mlib7z::Archive> facade;
    // Node storage keeps borrowed string pointers stable as other indices load.
    std::unordered_map<size_t, std::string> name_cache;
    std::unordered_map<size_t, std::string> raw_name_cache;
    std::unordered_map<size_t, std::string> sym_link_cache;
    std::unordered_map<size_t, std::string> hard_link_cache;
};

// ====================================================================
// Error conversion
// ====================================================================
static lib7z_error_t toCErr(const ErrorCode& e) {
    if (e == ErrorCode::VolumeMissing)
        return LIB7Z_ERR_VOLUME_MISSING;
    if (e == ErrorCode::PasswordRequired)
        return LIB7Z_ERR_PASSWORD_REQUIRED;
    return static_cast<lib7z_error_t>(toInt(e));
}

static lib7z_error_t makeArchiveHandle(mlib7z::Result<std::unique_ptr<mlib7z::Archive>> opened,
                                       mlib7z_archive_t* out_archive, lib7z_error_t status = LIB7Z_OK) {
    if (!opened)
        return toCErr(opened.error());
    auto handle = std::make_unique<mlib7z_archive_s>();
    handle->facade = std::move(opened.value());
    *out_archive = handle.release();
    return status;
}

static uint32_t unixTime(const mlib7z::ArchiveItem& item) {
    if (!item.mTime)
        return 0;
    const auto ticks = time::toNtfs(*item.mTime);
    if (!ticks)
        return 0;
    const auto seconds = static_cast<Int64>(*ticks / time::kTicksPerSecond) - time::kUnixEpochSeconds;
    return seconds < 0 || seconds > UINT32_MAX ? 0 : static_cast<uint32_t>(seconds);
}

static auto progressCallback(mlib7z_progress_cb callback, void* userData) -> mlib7z::ProgressCallback {
    if (!callback)
        return nullptr;
    return [callback, userData](const mlib7z::ProgressInfo& info) {
        const mlib7z_progress_info_t progress{info.currentItem.c_str(),
                                              info.currentItemBytes,
                                              info.currentItemTotalBytes,
                                              info.totalBytesProcessed,
                                              info.totalBytesExpected,
                                              info.completedItems,
                                              info.totalItems,
                                              info.totalBytesRead,
                                              info.totalBytesEncoded,
                                              info.totalBytesCompressed,
                                              info.totalBytesWritten,
                                              info.phaseBytesExpected,
                                              info.phaseBytesWritten,
                                              static_cast<mlib7z_progress_phase_t>(info.phase)};
        return callback(&progress, userData) == 0;
    };
}

static auto toCreateOptions(const mlib7z_create_options_t* opts, mlib7z::CreateOptions& out) -> lib7z_error_t {
    out = mlib7z::CreateOptions{};
    if (!opts)
        return LIB7Z_OK;
    if (opts->compression_level < -1 || opts->compression_level > 9)
        return LIB7Z_ERR_INVALID_ARG;
    if (opts->solid < -1 || opts->solid > 1)
        return LIB7Z_ERR_INVALID_ARG;
    if (opts->header_encryption < -1 || opts->header_encryption > 1)
        return LIB7Z_ERR_INVALID_ARG;
    if (opts->format && *opts->format)
        out.format = opts->format;
    out.compressionLevel = opts->compression_level;
    if (opts->method && *opts->method)
        out.method = opts->method;
    if (opts->solid >= 0)
        out.solid = (opts->solid != 0);
    if (opts->password)
        out.password = opts->password;
    if (opts->header_encryption >= 0)
        out.headerEncryption = (opts->header_encryption != 0);
    if (opts->encryption_method && *opts->encryption_method)
        out.encryptionMethod = std::string(opts->encryption_method);
    if (opts->base_dir && *opts->base_dir)
        out.baseDir = std::filesystem::u8path(opts->base_dir);
    out.volumeSize = opts->volume_size;
    out.onProgress = progressCallback(opts->progress_cb, opts->user_data);
    return LIB7Z_OK;
}

static auto toExtractOptions(const mlib7z_extract_options_t* opts, mlib7z::ExtractOptions& out) -> lib7z_error_t {
    out = mlib7z::ExtractOptions{};
    if (!opts)
        return LIB7Z_OK;
    switch (opts->overwrite_policy) {
    case MLIB7Z_OVERWRITE_ALWAYS:
        out.overwritePolicy = mlib7z::OverwritePolicy::Always;
        break;
    case MLIB7Z_OVERWRITE_SKIP:
        out.overwritePolicy = mlib7z::OverwritePolicy::Skip;
        break;
    case MLIB7Z_OVERWRITE_RENAME_OUTPUT:
        out.overwritePolicy = mlib7z::OverwritePolicy::RenameOutput;
        break;
    case MLIB7Z_OVERWRITE_RENAME_EXISTING:
        out.overwritePolicy = mlib7z::OverwritePolicy::RenameExisting;
        break;
    default:
        return LIB7Z_ERR_INVALID_ARG;
    }
    // C/ctypes callers can supply integers outside the C++ enum's value range.
    // Read the representation without an enum load, which itself would be UB.
    std::underlying_type_t<mlib7z_error_policy_t> errorPolicy;
    std::memcpy(&errorPolicy, &opts->error_policy, sizeof(errorPolicy));
    if (errorPolicy != MLIB7Z_ERROR_POLICY_ABORT &&
        errorPolicy != MLIB7Z_ERROR_POLICY_SKIP_AND_CONTINUE) {
        return LIB7Z_ERR_INVALID_ARG;
    }
    out.errorPolicy = errorPolicy == MLIB7Z_ERROR_POLICY_SKIP_AND_CONTINUE ? mlib7z::ErrorPolicy::SkipAndContinue
                                                                        : mlib7z::ErrorPolicy::Abort;
    out.preserveTimestamps = (opts->preserve_timestamps != 0);
    out.preservePosixAttributes = (opts->preserve_posix_attributes != 0);
    out.preserveLinks = (opts->preserve_links != 0);
    out.stripPath = (opts->strip_path != 0);
    out.preserveAlternateStreams = (opts->preserve_alternate_streams != 0);
    out.onProgress = progressCallback(opts->progress_cb, opts->user_data);
    return LIB7Z_OK;
}

// ====================================================================
// Library lifecycle
// ====================================================================
extern "C" {
LIB7Z_API const char* mlib7z_version(void) {
    return MLIB7Z_VERSION_STRING;
}

// ====================================================================
// Modern Archive facade: every entry point contains C++ exceptions.
// ====================================================================
LIB7Z_API lib7z_error_t mlib7z_transaction_create_with_encoding(const char* path,
                                                                const mlib7z_create_options_t* options,
                                                                const char* encoding, mlib7z_transaction_t* out_tx) {
    if (!out_tx)
        return LIB7Z_ERR_INVALID_ARG;
    *out_tx = nullptr;
    try {
        if (!path || !*path)
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::CreateOptions opts;
        if (auto err = toCreateOptions(options, opts); err != LIB7Z_OK)
            return err;
        if (opts.volumeSize)
            return LIB7Z_ERR_UNSUPPORTED;
        if (encoding)
            opts.filenameEncoding = encoding;
        auto handle = std::make_unique<mlib7z_transaction_s>();
        handle->transaction = std::make_unique<mlib7z::ArchiveTransaction>(std::filesystem::u8path(path), opts);
        *out_tx = handle.release();
        return LIB7Z_OK;
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_create(const char* path, const mlib7z_create_options_t* options,
                                                  mlib7z_transaction_t* out_tx) {
    try {
        return mlib7z_transaction_create_with_encoding(path, options, nullptr, out_tx);
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_add_file(mlib7z_transaction_t tx, const char* source, const char* name) {
    try {
        if (!tx || !tx->transaction || !source || !*source || !name)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = tx->transaction->addFile(std::filesystem::u8path(source), name);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_remove(mlib7z_transaction_t tx, const char* path) {
    try {
        if (!tx || !tx->transaction || !path || !*path)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = tx->transaction->removeExact(path);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_rename(mlib7z_transaction_t tx, const char* old_name, const char* new_name) {
    try {
        if (!tx || !tx->transaction || !old_name || !*old_name || !new_name || !*new_name)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = tx->transaction->rename(old_name, new_name);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_commit(mlib7z_transaction_t tx) {
    try {
        if (!tx || !tx->transaction || false)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = tx->transaction->commit();
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}
LIB7Z_API lib7z_error_t mlib7z_transaction_abort(mlib7z_transaction_t tx) {
    try {
        if (!tx || !tx->transaction)
            return LIB7Z_ERR_INVALID_ARG;
        tx->transaction->abort();
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API void mlib7z_transaction_close(mlib7z_transaction_t tx) {
    try {
        delete tx;
    } catch (...) {}
}

LIB7Z_API void mlib7z_create_options_init(mlib7z_create_options_t* options) {
    if (!options)
        return;
    *options = {};
    options->compression_level = -1;
    options->solid = -1;
    options->header_encryption = -1;
}

LIB7Z_API void mlib7z_extract_options_init(mlib7z_extract_options_t* options) {
    if (!options)
        return;
    *options = {};
    options->overwrite_policy = MLIB7Z_OVERWRITE_ALWAYS;
    options->preserve_timestamps = 1;
    options->preserve_posix_attributes = 1;
    options->preserve_links = 1;
    options->strip_path = 0;
    options->error_policy = MLIB7Z_ERROR_POLICY_ABORT;
    options->preserve_alternate_streams = 0;
}

LIB7Z_API lib7z_error_t mlib7z_create_archive(const char* archive_path, const char** file_paths, size_t file_count,
                                              const char* password) {
    return mlib7z_create_archive_with_progress(archive_path, file_paths, file_count, password, nullptr, nullptr);
}

LIB7Z_API lib7z_error_t mlib7z_create_archive_with_progress(const char* archive_path, const char** file_paths,
                                                            size_t file_count, const char* password,
                                                            mlib7z_progress_cb cb, void* user_data) {
    mlib7z_create_options_t opts{};
    mlib7z_create_options_init(&opts);
    opts.password = password;
    opts.progress_cb = cb;
    opts.user_data = user_data;
    return mlib7z_create_archive_ex(archive_path, file_paths, file_count, &opts);
}

LIB7Z_API lib7z_error_t mlib7z_create_archive_ex(const char* archive_path, const char** file_paths, size_t file_count,
                                                 const mlib7z_create_options_t* options) {
    return mlib7z_create_archive_with_engine_options(archive_path, file_paths, file_count, options, nullptr);
}

LIB7Z_API lib7z_error_t mlib7z_create_archive_with_engine_options(const char* archive_path, const char** file_paths,
                                                                  size_t file_count,
                                                                  const mlib7z_create_options_t* options,
                                                                  const mlib7z_engine_options_t* engine_options) {
    try {
        if (!archive_path || !*archive_path || !file_paths || !file_count || file_count > UINT32_MAX)
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::CreateOptions cppOptions;
        if (const auto err = toCreateOptions(options, cppOptions); err != LIB7Z_OK)
            return err;
        if (engine_options) {
            if (engine_options->solid_block_size)
                cppOptions.solidBlockSize = engine_options->solid_block_size;
            cppOptions.threads = engine_options->threads;
            cppOptions.dictionarySize = engine_options->dictionary_size;
            if (engine_options->filename_encoding)
                cppOptions.filenameEncoding = engine_options->filename_encoding;
        }
        std::vector<std::filesystem::path> paths;
        paths.reserve(file_count);
        for (size_t i = 0; i < file_count; ++i) {
            if (!file_paths[i] || !*file_paths[i])
                return LIB7Z_ERR_INVALID_ARG;
            paths.push_back(std::filesystem::u8path(file_paths[i]));
        }
        auto result = mlib7z::Archive::create(std::filesystem::u8path(archive_path), paths, cppOptions);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory(const char* archive_path, const char* dir_path,
                                                             const char* password) {
    mlib7z_create_options_t opts{};
    mlib7z_create_options_init(&opts);
    opts.password = password;
    return mlib7z_create_archive_from_directory_ex(archive_path, dir_path, &opts);
}

LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory_ex(const char* archive_path, const char* dir_path,
                                                                const mlib7z_create_options_t* options) {
    try {
        if (!archive_path || !*archive_path || !dir_path || !*dir_path)
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::CreateOptions cppOptions;
        if (const auto err = toCreateOptions(options, cppOptions); err != LIB7Z_OK)
            return err;
        const auto source = std::filesystem::u8path(dir_path);
        std::error_code error;
        const bool directory = std::filesystem::is_directory(source, error);
        if (error)
            return error == std::errc::no_such_file_or_directory ? LIB7Z_ERR_FILE_NOT_FOUND : LIB7Z_ERR_READ_ERROR;
        if (!directory)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = mlib7z::Archive::create(std::filesystem::u8path(archive_path), source, cppOptions);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive) {
    try {
        if (!out_archive)
            return LIB7Z_ERR_INVALID_ARG;
        *out_archive = nullptr;
        if (!path || !*path)
            return LIB7Z_ERR_INVALID_ARG;
        const auto archivePath = std::filesystem::u8path(path);
        auto opened = mlib7z::Archive::open(archivePath, password ? password : "");
        if ((!password || !*password) && opened.error() == ErrorCode::PasswordRequired)
            return makeArchiveHandle(mlib7z::Archive::openLocked(archivePath), out_archive,
                                     LIB7Z_ERR_PASSWORD_REQUIRED);
        return makeArchiveHandle(std::move(opened), out_archive);
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password,
                                           mlib7z_archive_t* out_archive) {
    try {
        if (!out_archive)
            return LIB7Z_ERR_INVALID_ARG;
        *out_archive = nullptr;
        if (!data || !size)
            return LIB7Z_ERR_INVALID_ARG;
        auto opened = mlib7z::Archive::openMemory(data, size, password ? password : "");
        if ((!password || !*password) && opened.error() == ErrorCode::PasswordRequired)
            return makeArchiveHandle(mlib7z::Archive::openMemoryLocked(data, size), out_archive,
                                     LIB7Z_ERR_PASSWORD_REQUIRED);
        return makeArchiveHandle(std::move(opened), out_archive);
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API void mlib7z_close(mlib7z_archive_t archive) {
    try {
        delete archive;
    } catch (const std::exception&) {
    } catch (...) {}
}

LIB7Z_API int mlib7z_is_header_encrypted(mlib7z_archive_t archive) {
    try {
        return archive && archive->facade->isHeaderEncrypted() ? 1 : 0;
    } catch (const std::exception&) { return 0; } catch (...) {
        return 0;
    }
}

LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password) {
    try {
        if (!archive || !password)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = archive->facade->unlock(password);
        if (!result)
            return toCErr(result.error());
        archive->name_cache.clear();
        archive->raw_name_cache.clear();
        archive->sym_link_cache.clear();
        archive->hard_link_cache.clear();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_format_name(mlib7z_archive_t archive, char* out_buf, size_t* inout_len) {
    try {
        if (!archive || !inout_len)
            return LIB7Z_ERR_INVALID_ARG;
        const auto name = archive->facade->formatName();
        const auto capacity = *inout_len;
        *inout_len = name.size() + 1;
        if (!out_buf)
            return LIB7Z_OK;
        if (capacity < *inout_len)
            return LIB7Z_ERR_FAIL;
        std::memcpy(out_buf, name.c_str(), *inout_len);
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding) {
    try {
        if (!archive || !encoding)
            return LIB7Z_ERR_INVALID_ARG;
        auto result = archive->facade->setEncoding(encoding);
        if (!result)
            return toCErr(result.error());
        archive->name_cache.clear();
        archive->raw_name_cache.clear();
        archive->sym_link_cache.clear();
        archive->hard_link_cache.clear();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_get_encoding(mlib7z_archive_t archive, char* out_buf, size_t* inout_len) {
    try {
        if (!archive || !inout_len)
            return LIB7Z_ERR_INVALID_ARG;
        const auto name = archive->facade->encoding();
        const auto capacity = *inout_len;
        *inout_len = name.size() + 1;
        if (!out_buf)
            return LIB7Z_OK;
        if (capacity < *inout_len)
            return LIB7Z_ERR_FAIL;
        std::memcpy(out_buf, name.c_str(), *inout_len);
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_item_raw_name(mlib7z_archive_t archive, size_t index, const char** out_raw_name,
                                             size_t* out_len) {
    try {
        if (out_raw_name)
            *out_raw_name = nullptr;
        if (out_len)
            *out_len = 0;
        if (!archive || !out_raw_name || !out_len || index >= archive->facade->count())
            return LIB7Z_ERR_INVALID_ARG;
        auto cached = archive->raw_name_cache.find(index);
        if (cached == archive->raw_name_cache.end()) {
            auto item = archive->facade->item(index);
            if (!item)
                return toCErr(item.error());
            cached = archive->raw_name_cache.try_emplace(index, std::move(item.value().rawName)).first;
        }
        const auto& raw = cached->second;
        *out_raw_name = raw.data();
        *out_len = raw.size();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count) {
    try {
        if (!out_count)
            return LIB7Z_ERR_INVALID_ARG;
        *out_count = 0;
        if (!archive)
            return LIB7Z_ERR_INVALID_ARG;
        *out_count = archive->facade->count();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_detected_offset(mlib7z_archive_t archive, uint64_t* out_offset) {
    if (!archive || !out_offset) return LIB7Z_ERR_INVALID_ARG;
    *out_offset = archive->facade->detectedOffset();
    return LIB7Z_OK;
}

LIB7Z_API lib7z_error_t mlib7z_missing_volume(const char* path, size_t* out_index, char* out_name, size_t* inout_len) {
    try {
        if (!path || !out_index || !inout_len) return LIB7Z_ERR_INVALID_ARG;
        const auto resolved = lib7z::archive::SmartVolumeResolver::resolve(std::filesystem::u8path(path));
        if (resolved.status != lib7z::ErrorCode::VolumeMissing) return toCErr(resolved.status);
        *out_index = resolved.missingVolumeIndex;
        const auto capacity = *inout_len;
        *inout_len = resolved.missingVolumeName.size() + 1;
        if (!out_name) return LIB7Z_OK;
        if (capacity < *inout_len) return LIB7Z_ERR_INVALID_ARG;
        std::memcpy(out_name, resolved.missingVolumeName.c_str(), *inout_len);
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API lib7z_error_t mlib7z_volume_count(mlib7z_archive_t archive, size_t* out_count) {
    try {
        if (!out_count)
            return LIB7Z_ERR_INVALID_ARG;
        *out_count = 0;
        if (!archive)
            return LIB7Z_ERR_INVALID_ARG;
        *out_count = archive->facade->volumeCount();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_root_item_count(mlib7z_archive_t archive, size_t* out_count) {
    try {
        if (!out_count)
            return LIB7Z_ERR_INVALID_ARG;
        *out_count = 0;
        if (!archive)
            return LIB7Z_ERR_INVALID_ARG;
        if (archive->facade->isHeaderEncrypted())
            return LIB7Z_ERR_PASSWORD_REQUIRED;
        *out_count = archive->facade->rootItemCount();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_has_single_root_folder(mlib7z_archive_t archive, int* out_has_single) {
    try {
        if (!out_has_single)
            return LIB7Z_ERR_INVALID_ARG;
        *out_has_single = 0;
        if (!archive)
            return LIB7Z_ERR_INVALID_ARG;
        if (archive->facade->isHeaderEncrypted())
            return LIB7Z_ERR_PASSWORD_REQUIRED;
        *out_has_single = archive->facade->hasSingleRootFolder() ? 1 : 0;
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_root_folder_name(mlib7z_archive_t archive, char* out_buf, size_t* inout_len) {
    try {
        if (!archive || !inout_len)
            return LIB7Z_ERR_INVALID_ARG;
        if (archive->facade->isHeaderEncrypted())
            return LIB7Z_ERR_PASSWORD_REQUIRED;
        const auto name = archive->facade->rootFolderName();
        const auto capacity = *inout_len;
        *inout_len = name.size() + 1;
        if (!out_buf)
            return LIB7Z_OK;
        if (capacity < *inout_len)
            return LIB7Z_ERR_FAIL;
        std::memcpy(out_buf, name.c_str(), *inout_len);
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info) {
    try {
        if (!out_info)
            return LIB7Z_ERR_INVALID_ARG;
        *out_info = {};
        if (!archive || index >= archive->facade->count())
            return LIB7Z_ERR_INVALID_ARG;
        auto result = archive->facade->item(index);
        if (!result)
            return toCErr(result.error());
        auto& item = result.value();
        const auto cached = archive->name_cache.try_emplace(index, std::move(item.name)).first;
        const char* symLink = nullptr;
        if (!item.symLink.empty()) {
            symLink = archive->sym_link_cache.try_emplace(index, std::move(item.symLink)).first->second.c_str();
        }
        const char* hardLink = nullptr;
        if (!item.hardLink.empty()) {
            hardLink = archive->hard_link_cache.try_emplace(index, std::move(item.hardLink)).first->second.c_str();
        }
        *out_info = {cached->second.c_str(),
                     item.size,
                     item.packedSize,
                     unixTime(item),
                     item.isDir ? 1 : 0,
                     item.encrypted ? 1 : 0,
                     item.crc.value_or(0),
                     item.crc.has_value() ? 1 : 0,
                     symLink,
                     hardLink};
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory(mlib7z_archive_t archive, size_t index, uint8_t** out_data, size_t* out_size) {
    return mlib7z_extract_item_to_memory_limited(archive, index, uint64_t{1} << 30, out_data, out_size);
}

LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory_limited(mlib7z_archive_t archive, size_t index, uint64_t max_bytes, uint8_t** out_data,
                                                      size_t* out_size) {
    try {
        if (out_data)
            *out_data = nullptr;
        if (out_size)
            *out_size = 0;
        if (!archive || !out_data || !out_size || index >= archive->facade->count())
            return LIB7Z_ERR_INVALID_ARG;
        std::vector<uint8_t> buffer;
        const auto result = archive->facade->extractToMemory(index, buffer, max_bytes);
        if (!result)
            return toCErr(result.error());
        if (buffer.empty())
            return LIB7Z_OK;
        auto* data = static_cast<uint8_t*>(std::malloc(buffer.size()));
        if (!data)
            return LIB7Z_ERR_OUT_OF_MEMORY;
        std::memcpy(data, buffer.data(), buffer.size());
        *out_data = data;
        *out_size = buffer.size();
        return LIB7Z_OK;
    } catch (const std::exception&) { return LIB7Z_ERR_FAIL; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API void mlib7z_free_memory(uint8_t* data) {
    try {
        std::free(data);
    } catch (const std::exception&) {
    } catch (...) {}
}

LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir) {
    return mlib7z_extract_all_with_progress(archive, dest_dir, nullptr, nullptr);
}

LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(mlib7z_archive_t archive, const char* dest_dir,
                                                         mlib7z_progress_cb cb, void* user_data) {
    try {
        if (!archive || !dest_dir || !*dest_dir)
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::ExtractOptions options;
        options.onProgress = progressCallback(cb, user_data);
        const auto result = archive->facade->extractAll(std::filesystem::u8path(dest_dir), options);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_extract_all_ex(mlib7z_archive_t archive, const char* dest_dir,
                                              mlib7z_error_policy_t error_policy) {
    mlib7z_extract_options_t opts{};
    mlib7z_extract_options_init(&opts);
    std::memcpy(&opts.error_policy, &error_policy, sizeof(error_policy));
    return mlib7z_extract_all_with_options(archive, dest_dir, &opts);
}

LIB7Z_API lib7z_error_t mlib7z_extract_all_with_options(mlib7z_archive_t archive, const char* dest_dir,
                                                        const mlib7z_extract_options_t* options) {
    try {
        if (!archive || !dest_dir || !*dest_dir)
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::ExtractOptions cppOptions;
        if (const auto err = toExtractOptions(options, cppOptions); err != LIB7Z_OK)
            return err;
        const auto result = archive->facade->extractAll(std::filesystem::u8path(dest_dir), cppOptions);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_extract_indices(mlib7z_archive_t archive, const size_t* indices, size_t index_count,
                                               const char* dest_dir, const mlib7z_extract_options_t* options,
                                               size_t* out_ok_count, size_t* out_err_count) {
    try {
        if (out_ok_count)
            *out_ok_count = 0;
        if (out_err_count)
            *out_err_count = 0;
        if (!archive || !dest_dir || !*dest_dir || (index_count && !indices))
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::ExtractOptions cppOptions;
        if (const auto err = toExtractOptions(options, cppOptions); err != LIB7Z_OK)
            return err;
        std::vector<size_t> selected;
        if (index_count)
            selected.assign(indices, indices + index_count);
        auto result = archive->facade->extract(selected, std::filesystem::u8path(dest_dir), cppOptions);
        if (!result)
            return toCErr(result.error());
        if (out_ok_count)
            *out_ok_count = result->okCount;
        if (out_err_count)
            *out_err_count = result->errCount;
        if (result->errCount && cppOptions.errorPolicy == mlib7z::ErrorPolicy::Abort)
            return LIB7Z_ERR_DATA_ERROR;
        return LIB7Z_OK;
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_extract_item_to_file(mlib7z_archive_t archive, size_t index, const char* dest_path,
                                                    const mlib7z_extract_options_t* options) {
    try {
        if (!archive || !dest_path || !*dest_path || index >= archive->facade->count())
            return LIB7Z_ERR_INVALID_ARG;
        mlib7z::ExtractOptions cppOptions;
        if (const auto err = toExtractOptions(options, cppOptions); err != LIB7Z_OK)
            return err;
        const auto result = archive->facade->extractItem(index, std::filesystem::u8path(dest_path), cppOptions);
        return result ? LIB7Z_OK : toCErr(result.error());
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t mlib7z_test(mlib7z_archive_t archive, const size_t* indices, size_t index_count,
                                    size_t* out_ok_count, size_t* out_err_count) {
    try {
        if (out_ok_count)
            *out_ok_count = 0;
        if (out_err_count)
            *out_err_count = 0;
        if (!archive || (index_count && !indices))
            return LIB7Z_ERR_INVALID_ARG;
        std::vector<size_t> selected;
        if (index_count)
            selected.assign(indices, indices + index_count);
        auto result = archive->facade->test(selected);
        if (!result)
            return toCErr(result.error());
        if (out_ok_count)
            *out_ok_count = result->okCount;
        if (out_err_count)
            *out_err_count = result->errCount;
        return result->errCount ? LIB7Z_ERR_DATA_ERROR : LIB7Z_OK;
    } catch (const std::bad_alloc&) { return LIB7Z_ERR_OUT_OF_MEMORY; } catch (...) {
        return LIB7Z_ERR_FAIL;
    }
}

LIB7Z_API lib7z_error_t lib7z_init(void) {
    try {
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API void lib7z_cleanup(void) {
    try {
    } catch (...) {}
}
LIB7Z_API const char* lib7z_error_string(lib7z_error_t err) {
    try {
        return errorMessage(fromInt(static_cast<Int32>(err))).data();
    } catch (...) { return "Operation failed"; }
}

// ====================================================================
// Archive reading
// ====================================================================
LIB7Z_API lib7z_error_t lib7z_reader_open_file(lib7z_reader_t* out, const char* path) {
    try {
        if (!out)
            return LIB7Z_ERR_INVALID_ARG;
        *out = nullptr;
        if (!path)
            return LIB7Z_ERR_INVALID_ARG;
        auto opened = mlib7z::Archive::open(std::filesystem::u8path(path));
        if (!opened)
            return toCErr(opened.error());
        *out = new lib7z_reader_s{std::move(opened.value())};
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API lib7z_error_t lib7z_reader_open_memory(lib7z_reader_t* out, const uint8_t* data, size_t size) {
    try {
        if (!out)
            return LIB7Z_ERR_INVALID_ARG;
        *out = nullptr;
        if (!data)
            return LIB7Z_ERR_INVALID_ARG;
        auto opened = mlib7z::Archive::openMemory(data, size);
        if (!opened)
            return toCErr(opened.error());
        *out = new lib7z_reader_s{std::move(opened.value())};
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API void lib7z_reader_close(lib7z_reader_t r) {
    try {
        delete r;
    } catch (...) {}
}
LIB7Z_API uint32_t lib7z_reader_num_items(lib7z_reader_t r) {
    try {
        return r ? static_cast<uint32_t>(r->facade->count()) : 0;
    } catch (...) { return 0; }
}

LIB7Z_API lib7z_error_t lib7z_reader_item_name(lib7z_reader_t r, uint32_t i, char* name, size_t* cap) {
    try {
        if (!r || !name || !cap)
            return LIB7Z_ERR_INVALID_ARG;
        auto item = r->facade->item(i);
        if (!item)
            return toCErr(item.error());
        const size_t n = item.value().name.size();
        if (*cap <= n) {
            *cap = n + 1;
            return LIB7Z_ERR_FAIL;
        }
        std::memcpy(name, item.value().name.c_str(), n + 1);
        *cap = n;
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API lib7z_error_t lib7z_reader_item_size(lib7z_reader_t r, uint32_t i, uint64_t* sz) {
    try {
        if (!r || !sz)
            return LIB7Z_ERR_INVALID_ARG;
        auto item = r->facade->item(i);
        if (!item)
            return toCErr(item.error());
        *sz = item.value().size;
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API lib7z_error_t lib7z_reader_item_packed_size(lib7z_reader_t r, uint32_t i, uint64_t* ps) {
    try {
        if (!r || !ps)
            return LIB7Z_ERR_INVALID_ARG;
        auto item = r->facade->item(i);
        if (!item)
            return toCErr(item.error());
        *ps = item.value().packedSize;
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API lib7z_error_t lib7z_reader_item_is_dir(lib7z_reader_t r, uint32_t i, int* d) {
    try {
        if (!r || !d)
            return LIB7Z_ERR_INVALID_ARG;
        auto item = r->facade->item(i);
        if (!item)
            return toCErr(item.error());
        *d = item.value().isDir ? 1 : 0;
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

// The existing C callback receives one complete file, valid until it returns.
LIB7Z_API lib7z_error_t lib7z_reader_extract(lib7z_reader_t r, const uint32_t* indices, uint32_t num_items,
                                             lib7z_extract_callback_t callback, void* userdata) {
    try {
        if (!r || !callback || (num_items != UINT32_MAX && num_items && !indices))
            return LIB7Z_ERR_INVALID_ARG;
        const bool all = (num_items == UINT32_MAX);
        const size_t count = all ? r->facade->count() : num_items;
        for (size_t i = 0; i < count; ++i) {
            const size_t idx = all ? i : indices[i];
            auto ai = r->facade->item(idx);
            if (!ai)
                return toCErr(ai.error());
            const std::string& name = ai.value().name;
            std::vector<Byte> data;
            if (!ai.value().isDir) {
                auto extRes = r->facade->extractToMemory(idx, data);
                if (!extRes)
                    return toCErr(extRes.error());
            }
            if (callback(name.c_str(), data.empty() ? nullptr : data.data(), data.size(), userdata))
                return LIB7Z_ERR_ABORTED;
        }
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

// ====================================================================
// Archive writing
// ====================================================================
struct FfiUpdateCallback : archive::IArchiveUpdateCallback {
    const std::vector<FfiWriteItem>& items;
    explicit FfiUpdateCallback(const std::vector<FfiWriteItem>& items) : items(items) {}
    auto getUpdateItemInfo(UInt32 i, Int32* nd, Int32* np, UInt32* ia) -> VoidResult override {
        if (i >= items.size())
            return ErrorCode::InvalidArg;
        *nd = 1;
        *np = 1;
        *ia = UINT32_MAX;
        return {};
    }
    auto getStream(UInt32 i, std::unique_ptr<io::SequentialReader>* in) -> VoidResult override {
        if (i >= items.size())
            return ErrorCode::InvalidArg;
        const auto& item = items[i];
        if (item.sourcePath) {
            auto stream = std::make_unique<io::FileInStream>();
            auto opened = stream->open(item.sourcePath->c_str());
            if (!opened)
                return opened.error();
            *in = std::move(stream);
        } else {
            *in = std::make_unique<io::MemoryReader>(item.data.data(), item.data.size());
        }
        return {};
    }
    auto getArchiveSize(UInt32 i, UInt64* size) -> VoidResult override {
        if (i >= items.size())
            return ErrorCode::InvalidArg;
        const auto& item = items[i];
        if (item.sourcePath) {
            io::FileInStream input;
            Z7_TRY(input.open(item.sourcePath->c_str()));
            auto result = input.size();
            if (!result)
                return result.error();
            *size = *result;
        } else {
            *size = item.data.size();
        }
        return {};
    }
    auto getArchiveName(UInt32 i, std::string* name) -> VoidResult override {
        if (i >= items.size())
            return ErrorCode::NotImplemented;
        *name = items[i].name;
        return {};
    }
};

LIB7Z_API lib7z_error_t lib7z_writer_create(lib7z_writer_t* out, const char* outputPath, const char* format) {
    try {
        if (!out)
            return LIB7Z_ERR_INVALID_ARG;
        *out = nullptr;
        if (!outputPath || !format)
            return LIB7Z_ERR_INVALID_ARG;
        auto* entry = core::ArchiveRegistry::instance().findWriterByExtension(format);
        if (!entry || !entry->createWriter)
            return LIB7Z_ERR_UNSUPPORTED;
        auto w = std::make_unique<lib7z_writer_s>();
        w->writer = entry->createWriter();
        if (!w->writer)
            return LIB7Z_ERR_UNSUPPORTED;
        w->outputPath = outputPath;
        *out = w.release();
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API lib7z_error_t lib7z_writer_add_data(lib7z_writer_t w, const char* archiveName, const uint8_t* data,
                                              size_t size, int is_dir) {
    try {
        if (!w || w->finished || (!data && size) || !archiveName || w->items.size() >= UINT32_MAX)
            return LIB7Z_ERR_INVALID_ARG;
        if (is_dir)
            return LIB7Z_ERR_UNSUPPORTED;
        FfiWriteItem item{archiveName, std::nullopt, {}};
        if (size)
            item.data.assign(data, data + size);
        w->items.push_back(std::move(item));
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API lib7z_error_t lib7z_writer_add_file(lib7z_writer_t w, const char* archiveName, const char* sourcePath) {
    try {
        if (!w || w->finished || !archiveName || !sourcePath || w->items.size() >= UINT32_MAX)
            return LIB7Z_ERR_INVALID_ARG;
        // Validate availability without reading contents; finish opens the stream.
        io::FileInStream stream;
        if (!stream.open(sourcePath))
            return LIB7Z_ERR_FILE_NOT_FOUND;
        w->items.push_back(FfiWriteItem{archiveName, std::string(sourcePath), {}});
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API lib7z_error_t lib7z_writer_finish(lib7z_writer_t w) {
    try {
        if (!w || w->finished)
            return LIB7Z_ERR_INVALID_ARG;
        auto fs = std::make_unique<io::FileOutStream>();
        if (!fs->createAlways(w->outputPath.c_str()))
            return LIB7Z_ERR_WRITE_ERROR;
        FfiUpdateCallback cb(w->items);
        auto res = w->writer->updateItems(std::move(fs), static_cast<UInt32>(w->items.size()), &cb);
        w->finished = true;
        return res ? LIB7Z_OK : LIB7Z_ERR_FAIL;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

LIB7Z_API void lib7z_writer_close(lib7z_writer_t w) {
    try {
        delete w;
    } catch (...) {}
}

// ====================================================================
// Compression
// ====================================================================
LIB7Z_API lib7z_error_t lib7z_codec_create(lib7z_codec_t* out, const char* method, int encode) {
    try {
        if (!out || !method)
            return LIB7Z_ERR_INVALID_ARG;
        auto& reg = core::CodecRegistry::instance();
        std::unique_ptr<codec::ICoder> coder;
        if (encode)
            coder = reg.createEncoder(0x30101);
        else
            coder = reg.createDecoder(0x30101);
        if (!coder)
            return LIB7Z_ERR_UNSUPPORTED;
        *out = new lib7z_codec_s{std::move(coder)};
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API lib7z_error_t lib7z_codec_process(lib7z_codec_t c, const uint8_t* in, size_t isz, uint8_t* out, size_t* osz) {
    try {
        if (!c || !in || !out || !osz)
            return LIB7Z_ERR_INVALID_ARG;
        io::MemoryReader mr(in, isz);
        io::MemoryWriter mw;
        auto res = c->impl->code(mr, mw, isz, {}, nullptr);
        if (!res)
            return toCErr(res.error());
        if (mw.size() > *osz) {
            *osz = mw.size();
            return LIB7Z_ERR_FAIL;
        }
        std::memcpy(out, mw.data(), mw.size());
        *osz = mw.size();
        return LIB7Z_OK;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}
LIB7Z_API void lib7z_codec_destroy(lib7z_codec_t c) {
    try {
        delete c;
    } catch (...) {}
}

// ====================================================================
// Hashing
// ====================================================================
LIB7Z_API lib7z_error_t lib7z_hash_calc(const char* m, const uint8_t* d, size_t ds, uint8_t* dig, size_t* dsz) {
    try {
        (void)m;
        (void)d;
        (void)ds;
        (void)dig;
        (void)dsz;
        return LIB7Z_ERR_NOT_IMPLEMENTED;
    } catch (...) { return LIB7Z_ERR_FAIL; }
}

// ====================================================================
// Format / Codec listing
// ====================================================================
LIB7Z_API void lib7z_list_formats(lib7z_format_callback_t cb, void* ud) {
    try {
        if (!cb)
            return;
        auto& reg = core::ArchiveRegistry::instance();
        for (size_t i = 0; i < reg.formatCount(); i++) {
            auto& info = reg.formatInfo(i);
            std::string exts;
            for (auto& e : info.extensions) {
                if (!exts.empty())
                    exts += " ";
                exts += e;
            }
            cb(info.name.c_str(), exts.c_str(), ud);
        }
    } catch (...) {}
}
LIB7Z_API void lib7z_list_codecs(lib7z_codec_callback_t cb, void* ud) {
    try {
        if (!cb)
            return;
        auto& reg = core::CodecRegistry::instance();
        for (size_t i = 0; i < reg.codecCount(); i++) {
            auto& info = reg.codecInfo(i);
            cb(info.name.c_str(), info.id, info.encoderIsAssigned ? 1 : 0, ud);
        }
    } catch (...) {}
}

} // extern "C"
