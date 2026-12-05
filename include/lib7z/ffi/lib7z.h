// lib7z.h — C ABI for Mlib7z
// FFI-ready: Python ctypes, Rust FFI, Go cgo, C# P/Invoke, etc.
//
// All types are C-compatible. No C++ types in the public interface.
// Opaque handles hide C++ implementation details.
// Thread safety: handles are NOT thread-safe (one handle = one thread).

#ifndef LIB7Z_H
#define LIB7Z_H

#include <stddef.h>
#include <stdint.h>

#define MLIB7Z_VERSION_MAJOR 1
#define MLIB7Z_VERSION_MINOR 5
#define MLIB7Z_VERSION_PATCH 0
#define MLIB7Z_VERSION_STRING "1.5.0"

#ifdef __cplusplus
extern "C" {
#endif

// ====================================================================
// Platform export macro
// ====================================================================
#if defined(_WIN32) || defined(__CYGWIN__)
    #ifdef LIB7Z_BUILDING_DLL
        #define LIB7Z_API __declspec(dllexport)
    #else
        #define LIB7Z_API __declspec(dllimport)
    #endif
#else
    #define LIB7Z_API __attribute__((visibility("default")))
#endif

// Returns a static, null-terminated library version string; do not free it.
LIB7Z_API const char* mlib7z_version(void);

// ====================================================================
// Error codes
// ====================================================================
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

// ====================================================================
// Modern Archive facade
// ====================================================================
typedef struct mlib7z_archive_s* mlib7z_archive_t;

typedef enum {
    MLIB7Z_PROGRESS_NONE = 0,
    MLIB7Z_PROGRESS_PACKING = 1,
    MLIB7Z_PROGRESS_ENCODING = 2,
    MLIB7Z_PROGRESS_COMPLETED = 3,
    MLIB7Z_PROGRESS_READING = 4,
    MLIB7Z_PROGRESS_DECRYPTING = 5,
    MLIB7Z_PROGRESS_DECODING = 6,
    MLIB7Z_PROGRESS_WRITING = 7
} mlib7z_progress_phase_t;

typedef struct {
    const char* current_item;
    uint64_t current_item_bytes;
    uint64_t current_item_total_bytes;
    uint64_t total_bytes_processed; // Extraction: file bytes written or completed, excluding decoder work.
    uint64_t total_bytes_expected;
    size_t completed_items;
    size_t total_items;
    uint64_t total_bytes_read;
    uint64_t total_bytes_encoded; // Encoder input, or decoder output including intermediate coder streams.
    uint64_t total_bytes_compressed;
    uint64_t total_bytes_written; // Archive extent during creation, file bytes written during extraction.
    uint64_t phase_bytes_expected; // Zero denotes an indeterminate stage.
    uint64_t phase_bytes_written; // Bytes processed in this stage; resets between stages.
    mlib7z_progress_phase_t phase;
} mlib7z_progress_info_t;

// info and current_item are borrowed for this synchronous call only.
// Return 0 to continue, non-zero to cancel with LIB7Z_ERR_ABORTED.
typedef int (*mlib7z_progress_cb)(const mlib7z_progress_info_t* info, void* user_data);

typedef struct {
    const char* name; // UTF-8; borrowed until successful unlock, set_encoding or close.
    uint64_t size;
    uint64_t packed_size;
    uint32_t mtime_unix; // UTC Unix seconds; 0 if unavailable or out of range.
    int is_dir;
    int encrypted;
    uint32_t crc32; // 0 if unavailable (see has_crc).
    int has_crc; // 1 if crc32 is defined, 0 otherwise.
    const char* sym_link; // UTF-8; borrowed like name, or NULL if absent.
    const char* hard_link; // UTF-8; borrowed like name, or NULL if absent.
} mlib7z_item_info_t;

// Paths and passwords are UTF-8. NULL password means no password.
// With no password and encrypted metadata, returns LIB7Z_ERR_PASSWORD_REQUIRED
// and a locked *out_archive: unlock it or close it to release its resources.
// Other failures leave *out_archive NULL. No global initialization is required.
LIB7Z_API lib7z_error_t mlib7z_open_file(const char* path, const char* password, mlib7z_archive_t* out_archive);
// The caller must keep data alive and unchanged until the archive is closed.
LIB7Z_API lib7z_error_t mlib7z_open_memory(const uint8_t* data, size_t size, const char* password,
                                           mlib7z_archive_t* out_archive);
// NULL is accepted. Each non-NULL handle must be closed exactly once.
LIB7Z_API void mlib7z_close(mlib7z_archive_t archive);

// True while encrypted metadata is locked. NULL returns 0.
LIB7Z_API int mlib7z_is_header_encrypted(mlib7z_archive_t archive);
LIB7Z_API lib7z_error_t mlib7z_unlock(mlib7z_archive_t archive, const char* password);

// *inout_len is capacity on entry and required bytes INCLUDING NUL on exit.
// NULL out_buf queries the required length and succeeds. A short buffer returns
// LIB7Z_ERR_FAIL without writing to the buffer.
LIB7Z_API lib7z_error_t mlib7z_format_name(mlib7z_archive_t archive, char* out_buf, size_t* inout_len);
// Empty encoding restores reader defaults. Names change only after successful conversion.
LIB7Z_API lib7z_error_t mlib7z_set_encoding(mlib7z_archive_t archive, const char* encoding);
// Same buffer/length convention as mlib7z_format_name; default encoding is empty.
LIB7Z_API lib7z_error_t mlib7z_get_encoding(mlib7z_archive_t archive, char* out_buf, size_t* inout_len);
LIB7Z_API lib7z_error_t mlib7z_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_detected_offset(mlib7z_archive_t archive, uint64_t* out_offset);
LIB7Z_API lib7z_error_t mlib7z_missing_volume(const char* path, size_t* out_index, char* out_name, size_t* inout_len);
LIB7Z_API lib7z_error_t mlib7z_volume_count(mlib7z_archive_t archive, size_t* out_count);
// Topology queries require unlocked metadata.
LIB7Z_API lib7z_error_t mlib7z_root_item_count(mlib7z_archive_t archive, size_t* out_count);
LIB7Z_API lib7z_error_t mlib7z_has_single_root_folder(mlib7z_archive_t archive, int* out_has_single);
// Same buffer/length convention as mlib7z_format_name.
LIB7Z_API lib7z_error_t mlib7z_root_folder_name(mlib7z_archive_t archive, char* out_buf, size_t* inout_len);
LIB7Z_API lib7z_error_t mlib7z_item_info(mlib7z_archive_t archive, size_t index, mlib7z_item_info_t* out_info);
// Original bytes (7z: UTF-16LE), length excludes any terminator; may contain NUL.
// Empty if the format stores no filename. Borrowed until successful unlock,
// set_encoding or close. Failure resets outputs to NULL/0.
LIB7Z_API lib7z_error_t mlib7z_item_raw_name(mlib7z_archive_t archive, size_t index, const char** out_raw_name,
                                             size_t* out_len);

// The caller owns successful output and must use mlib7z_free_memory to release
// it. Empty output is NULL/0. On failure, outputs are reset to NULL/0.
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory_limited(mlib7z_archive_t archive, size_t index, uint64_t max_bytes, uint8_t** out_data, size_t* out_size);
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_memory(mlib7z_archive_t archive, size_t index, uint8_t** out_data,
                                                      size_t* out_size);
LIB7Z_API void mlib7z_free_memory(uint8_t* data);
LIB7Z_API lib7z_error_t mlib7z_extract_all(mlib7z_archive_t archive, const char* dest_dir);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_progress(mlib7z_archive_t archive, const char* dest_dir,
                                                         mlib7z_progress_cb cb, void* user_data);

typedef enum { MLIB7Z_ERROR_POLICY_ABORT = 0, MLIB7Z_ERROR_POLICY_SKIP_AND_CONTINUE = 1 } mlib7z_error_policy_t;

typedef enum {
    MLIB7Z_OVERWRITE_ALWAYS = 0,
    MLIB7Z_OVERWRITE_SKIP = 1,
    MLIB7Z_OVERWRITE_RENAME_OUTPUT = 2,
    MLIB7Z_OVERWRITE_RENAME_EXISTING = 3
} mlib7z_overwrite_policy_t;

typedef struct {
    mlib7z_overwrite_policy_t overwrite_policy;
    int preserve_timestamps; // 0 = off, non-zero = on (default 1).
    int preserve_posix_attributes; // 0 = off, non-zero = on (default 1).
    int preserve_links; // 0 = off, non-zero = on (default 1).
    int strip_path; // 0 = off (default), non-zero = on.
    mlib7z_error_policy_t error_policy;
    int preserve_alternate_streams; // 0 = off (default), non-zero = on.
    mlib7z_progress_cb progress_cb;
    void* user_data;
} mlib7z_extract_options_t;

LIB7Z_API void mlib7z_extract_options_init(mlib7z_extract_options_t* options);

// With SKIP_AND_CONTINUE, completed extraction succeeds even if some items failed.
LIB7Z_API lib7z_error_t mlib7z_extract_all_ex(mlib7z_archive_t archive, const char* dest_dir,
                                              mlib7z_error_policy_t error_policy);
LIB7Z_API lib7z_error_t mlib7z_extract_all_with_options(mlib7z_archive_t archive, const char* dest_dir,
                                                        const mlib7z_extract_options_t* options);
// Extract selected indices to dest_dir. NULL/0 indices extracts all items.
// out_ok_count and out_err_count are optional (may be NULL).
LIB7Z_API lib7z_error_t mlib7z_extract_indices(mlib7z_archive_t archive, const size_t* indices, size_t index_count,
                                               const char* dest_dir, const mlib7z_extract_options_t* options,
                                               size_t* out_ok_count, size_t* out_err_count);
// Extract one item to the exact output path dest_path.
LIB7Z_API lib7z_error_t mlib7z_extract_item_to_file(mlib7z_archive_t archive, size_t index, const char* dest_path,
                                                    const mlib7z_extract_options_t* options);
// Test archive payload integrity in memory without writing to disk.
// NULL/0 indices tests all items. out_ok_count and out_err_count are optional.
LIB7Z_API lib7z_error_t mlib7z_test(mlib7z_archive_t archive, const size_t* indices, size_t index_count,
                                    size_t* out_ok_count, size_t* out_err_count);

typedef struct {
    const char* format; // UTF-8; NULL or "" selects archive_path's extension.
    int compression_level; // -1 = format default, or 0-9.
    const char* method; // UTF-8; NULL or "" for format default.
    int solid; // -1 = format default, 0 = off, 1 = on.
    const char* password; // UTF-8; NULL or "" for no password.
    int header_encryption; // -1 = format default, 0 = off, 1 = on (-mhe).
    const char* encryption_method; // UTF-8; NULL or "" for default (e.g. "AES256", "ZipCrypto").
    const char* base_dir; // UTF-8; NULL or "" for default relative root.
    uint64_t volume_size; // 0 = single file; >0 splits into .001, .002, ...
    mlib7z_progress_cb progress_cb;
    void* user_data;
} mlib7z_create_options_t;

typedef struct {
    uint64_t solid_block_size;
    uint32_t threads;
    uint32_t dictionary_size;
    const char* filename_encoding;
} mlib7z_engine_options_t;

LIB7Z_API void mlib7z_create_options_init(mlib7z_create_options_t* options);

// Single-use transaction. Options are copied; callback/user_data must remain alive through commit.
// remove uses a literal path (including descendants), never wildcard matching.
typedef struct mlib7z_transaction_s* mlib7z_transaction_t;
LIB7Z_API lib7z_error_t mlib7z_transaction_create(const char* archive_path, const mlib7z_create_options_t* options, mlib7z_transaction_t* out_tx);
LIB7Z_API lib7z_error_t mlib7z_transaction_create_with_encoding(const char* archive_path, const mlib7z_create_options_t* options, const char* encoding, mlib7z_transaction_t* out_tx);
LIB7Z_API lib7z_error_t mlib7z_transaction_add_file(mlib7z_transaction_t tx, const char* source_path, const char* entry_name);
LIB7Z_API lib7z_error_t mlib7z_transaction_remove(mlib7z_transaction_t tx, const char* path);
LIB7Z_API lib7z_error_t mlib7z_transaction_rename(mlib7z_transaction_t tx, const char* old_name, const char* new_name);
LIB7Z_API lib7z_error_t mlib7z_transaction_commit(mlib7z_transaction_t tx);
LIB7Z_API lib7z_error_t mlib7z_transaction_abort(mlib7z_transaction_t tx);
// NULL is accepted; each handle must be closed exactly once, including after abort/commit.
LIB7Z_API void mlib7z_transaction_close(mlib7z_transaction_t tx);

// Create atomically, inferring the format from archive_path. All paths are UTF-8.
// Each input keeps its top-level name. GZ/BZ2/XZ require a single regular file.
LIB7Z_API lib7z_error_t mlib7z_create_archive(const char* archive_path, const char** file_paths, size_t file_count,
                                              const char* password);
LIB7Z_API lib7z_error_t mlib7z_create_archive_with_progress(const char* archive_path, const char** file_paths,
                                                            size_t file_count, const char* password,
                                                            mlib7z_progress_cb cb, void* user_data);
LIB7Z_API lib7z_error_t mlib7z_create_archive_ex(const char* archive_path, const char** file_paths, size_t file_count,
                                                 const mlib7z_create_options_t* options);
LIB7Z_API lib7z_error_t mlib7z_create_archive_with_engine_options(const char* archive_path, const char** file_paths,
                                                                  size_t file_count,
                                                                  const mlib7z_create_options_t* options,
                                                                  const mlib7z_engine_options_t* engine_options);

LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory(const char* archive_path, const char* dir_path,
                                                             const char* password);
LIB7Z_API lib7z_error_t mlib7z_create_archive_from_directory_ex(const char* archive_path, const char* dir_path,
                                                                const mlib7z_create_options_t* options);

// ====================================================================
// Opaque handle types
// ====================================================================
typedef struct lib7z_reader_s* lib7z_reader_t;
typedef struct lib7z_writer_s* lib7z_writer_t;
typedef struct lib7z_codec_s* lib7z_codec_t;

// ====================================================================
// Library lifecycle
// ====================================================================

// Initialize global state. Call once at program start.
LIB7Z_API lib7z_error_t lib7z_init(void);

// Cleanup global state. Call once at program end.
LIB7Z_API void lib7z_cleanup(void);

// Get human-readable error message.
LIB7Z_API const char* lib7z_error_string(lib7z_error_t err);

// ====================================================================
// Archive Reading
// ====================================================================

// Open an archive from a file path. Returns reader handle.
LIB7Z_API lib7z_error_t lib7z_reader_open_file(lib7z_reader_t* out, const char* path);

// Open an archive from memory with automatic format detection.
// The caller must keep data alive and unchanged until the reader is closed.
LIB7Z_API lib7z_error_t lib7z_reader_open_memory(lib7z_reader_t* out, const uint8_t* data, size_t size);

// Close and free a reader handle.
LIB7Z_API void lib7z_reader_close(lib7z_reader_t reader);

// Get number of items in the archive.
LIB7Z_API uint32_t lib7z_reader_num_items(lib7z_reader_t reader);

// Get item information by index.
// (name) buffer receives UTF-8 path. (name_cap) is in/out: capacity on entry, actual length on exit.
// Returns LIB7Z_OK if the item exists, error otherwise.
LIB7Z_API lib7z_error_t lib7z_reader_item_name(lib7z_reader_t reader, uint32_t index, char* name, size_t* name_cap);

LIB7Z_API lib7z_error_t lib7z_reader_item_size(lib7z_reader_t reader, uint32_t index, uint64_t* size);

LIB7Z_API lib7z_error_t lib7z_reader_item_packed_size(lib7z_reader_t reader, uint32_t index, uint64_t* packed_size);

LIB7Z_API lib7z_error_t lib7z_reader_item_is_dir(lib7z_reader_t reader, uint32_t index, int* is_dir);

// ====================================================================
// Archive Extraction
// ====================================================================

// Callback type: called for each extracted file.
// (name) is UTF-8 path, (data) and (size) are file contents, (userdata) is opaque.
// Data and name are valid only during the callback. Copy them to retain them.
// Return 0 to continue, non-zero to abort (LIB7Z_ERR_ABORTED).
typedef int (*lib7z_extract_callback_t)(const char* name, const uint8_t* data, size_t size, void* userdata);

// Extract items by index. indices sorted, num_items = 0xFFFFFFFF means "all".
LIB7Z_API lib7z_error_t lib7z_reader_extract(lib7z_reader_t reader, const uint32_t* indices, uint32_t num_items,
                                             lib7z_extract_callback_t callback, void* userdata);

// ====================================================================
// Archive Writing
// ====================================================================

// Create a new archive for writing. (format) is "7z", "zip", "tar", etc.
LIB7Z_API lib7z_error_t lib7z_writer_create(lib7z_writer_t* out, const char* path, const char* format);

// Add a file from disk to the archive.
LIB7Z_API lib7z_error_t lib7z_writer_add_file(lib7z_writer_t writer, const char* archive_name, const char* source_path);

// Add in-memory data as a file to the archive.
// The data is copied. NULL with size=0 adds an empty file.
// Directory creation (is_dir != 0) currently returns LIB7Z_ERR_UNSUPPORTED.
LIB7Z_API lib7z_error_t lib7z_writer_add_data(lib7z_writer_t writer, const char* archive_name, const uint8_t* data,
                                              size_t size, int is_dir);

// Finalize the archive. The handle must still be freed by lib7z_writer_close.
LIB7Z_API lib7z_error_t lib7z_writer_finish(lib7z_writer_t writer);

// Close and free a writer handle (discards if not finished).
LIB7Z_API void lib7z_writer_close(lib7z_writer_t writer);

// ====================================================================
// Compression / Decompression
// ====================================================================

// Create a codec. (method) is "LZMA", "LZMA2", etc. (encode) = 1 for compress, 0 for decompress.
LIB7Z_API lib7z_error_t lib7z_codec_create(lib7z_codec_t* out, const char* method, int encode);

// Process data through the codec. One-shot encode or decode.
// (out_size) is in/out: capacity on entry, actual output size on exit.
LIB7Z_API lib7z_error_t lib7z_codec_process(lib7z_codec_t codec, const uint8_t* in_data, size_t in_size,
                                            uint8_t* out_data, size_t* out_size);

// Destroy a codec handle.
LIB7Z_API void lib7z_codec_destroy(lib7z_codec_t codec);

// ====================================================================
// Hashing
// ====================================================================

// Compute hash of a data buffer. (method) is "CRC32", "SHA256", "MD5", etc.
// (digest) receives the hash bytes. (digest_size) is in/out: capacity on entry, actual on exit.
LIB7Z_API lib7z_error_t lib7z_hash_calc(const char* method, const uint8_t* data, size_t data_size, uint8_t* digest,
                                        size_t* digest_size);

// ====================================================================
// Utility
// ====================================================================

// List all supported archive formats. Callback receives format name and extension list.
typedef void (*lib7z_format_callback_t)(const char* name, const char* extensions, void* userdata);
LIB7Z_API void lib7z_list_formats(lib7z_format_callback_t callback, void* userdata);

// List all supported codec methods.
typedef void (*lib7z_codec_callback_t)(const char* name, uint32_t id, int has_encoder, void* userdata);
LIB7Z_API void lib7z_list_codecs(lib7z_codec_callback_t callback, void* userdata);

#ifdef __cplusplus
}
#endif

#endif // LIB7Z_H
