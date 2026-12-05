/* A C consumer of the public ABI. No C++ or core headers are included. */
#include "lib7z/ffi/lib7z.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "FAIL: %s (%s:%d)\n", #expr, __FILE__, __LINE__); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static const uint8_t kContent[] = {'C', 0, 'A', 'B', 'I', 255};

struct extraction_state {
    unsigned files;
    unsigned empty_files;
    int invalid;
};

static int collect(const char* name, const uint8_t* data, size_t size, void* userdata) {
    struct extraction_state* state = (struct extraction_state*)userdata;
    if (strcmp(name, "payload.bin") == 0) {
        state->files++;
        if (size != sizeof(kContent) || !data || memcmp(data, kContent, sizeof(kContent)) != 0)
            state->invalid = 1;
    } else if (strcmp(name, "empty.txt") == 0) {
        state->empty_files++;
        if (size != 0)
            state->invalid = 1;
    } else {
        state->invalid = 1;
    }
    return 0;
}

static int abort_extraction(const char* name, const uint8_t* data, size_t size, void* userdata) {
    unsigned* calls = (unsigned*)userdata;
    (void)name;
    (void)data;
    (void)size;
    (*calls)++;
    return 1;
}

int main(int argc, char** argv) {
    lib7z_writer_t writer = NULL;
    lib7z_reader_t reader = NULL;
    struct extraction_state state = {0, 0, 0};
    uint64_t size = 0;
    uint32_t selected = 1;
    unsigned abort_calls = 0;
    CHECK(argc == 2);
    CHECK(mlib7z_version() != NULL);
    CHECK(strcmp(mlib7z_version(), MLIB7Z_VERSION_STRING) == 0);
    {
        char version[32];
        CHECK(snprintf(version, sizeof(version), "%d.%d.%d", MLIB7Z_VERSION_MAJOR,
                       MLIB7Z_VERSION_MINOR, MLIB7Z_VERSION_PATCH) > 0);
        CHECK(strcmp(version, MLIB7Z_VERSION_STRING) == 0);
    }
    CHECK(lib7z_init() == LIB7Z_OK);
    CHECK(lib7z_writer_create(&writer, argv[1], "tar") == LIB7Z_OK);
    CHECK(writer != NULL);
    CHECK(lib7z_writer_add_data(writer, "payload.bin", kContent, sizeof(kContent), 0) == LIB7Z_OK);
    CHECK(lib7z_writer_add_data(writer, "empty.txt", NULL, 0, 0) == LIB7Z_OK);
    CHECK(lib7z_writer_add_data(writer, "directory/", NULL, 0, 1) == LIB7Z_ERR_UNSUPPORTED);
    CHECK(lib7z_writer_finish(writer) == LIB7Z_OK);
    CHECK(lib7z_writer_finish(writer) == LIB7Z_ERR_INVALID_ARG);
    CHECK(lib7z_writer_add_data(writer, "late", kContent, sizeof(kContent), 0) == LIB7Z_ERR_INVALID_ARG);
    lib7z_writer_close(writer);

    CHECK(lib7z_reader_open_file(&reader, argv[1]) == LIB7Z_OK);
    CHECK(lib7z_reader_num_items(reader) == 2);
    CHECK(lib7z_reader_item_size(reader, 0, &size) == LIB7Z_OK);
    CHECK(size == sizeof(kContent));
    CHECK(lib7z_reader_extract(reader, NULL, UINT32_MAX, collect, &state) == LIB7Z_OK);
    CHECK(state.files == 1 && state.empty_files == 1 && !state.invalid);
    CHECK(lib7z_reader_extract(reader, NULL, 1, collect, &state) == LIB7Z_ERR_INVALID_ARG);
    state.files = 0;
    state.empty_files = 0;
    CHECK(lib7z_reader_extract(reader, &selected, 1, collect, &state) == LIB7Z_OK);
    CHECK(state.files == 0 && state.empty_files == 1 && !state.invalid);
    CHECK(lib7z_reader_extract(reader, NULL, UINT32_MAX, abort_extraction, &abort_calls) == LIB7Z_ERR_ABORTED);
    CHECK(abort_calls == 1);
    lib7z_reader_close(reader);
    lib7z_cleanup();
    CHECK(remove(argv[1]) == 0);
    puts("C ABI: binary data, empty file, selection, lifecycle and cancellation passed");
    return 0;
}
