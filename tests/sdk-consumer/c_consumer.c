/* A pure C consumer of the installed shared library and its public header. */
#include <lib7z/ffi/lib7z.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    mlib7z_archive_t archive = NULL;
    lib7z_error_t err;
    const char* message;

    if (lib7z_init() != LIB7Z_OK) {
        fputs("C ABI initialization failed\n", stderr);
        return 1;
    }

    err = mlib7z_open_file("nonexistent.7z", NULL, &archive);
    if (err != LIB7Z_ERR_FILE_NOT_FOUND || archive != NULL) {
        fputs("Missing archive must return FILE_NOT_FOUND and a NULL handle\n", stderr);
        mlib7z_close(archive);
        lib7z_cleanup();
        return 1;
    }

    message = lib7z_error_string(LIB7Z_OK);
    if (message == NULL || strcmp(message, "Success") != 0) {
        fputs("C ABI success message is invalid\n", stderr);
        lib7z_cleanup();
        return 1;
    }

    lib7z_cleanup();
    puts("Installed C API: initialization, errors and NULL handle passed");
    return 0;
}
