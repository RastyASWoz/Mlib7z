/* Compile against the separately archived, unmodified Apple source tree.
   Check the state API because the upstream CLI mishandles empty output. */
#include "lzfse_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned char* load(const char* path, size_t* size) {
    FILE* f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END)) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0 || n > 268435456) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    *size = (size_t)n;
    unsigned char* p = calloc(*size + 64, 1);
    if (!p || fread(p, 1, *size, f) != *size) {
        free(p);
        fclose(f);
        return NULL;
    }
    fclose(f);
    return p;
}
int main(int argc, char** argv) {
    if (argc != 3)
        return 2;
    size_t packed = 0, size = 0;
    unsigned char *src = load(argv[1], &packed), *expected = load(argv[2], &size);
    unsigned char* out = calloc(size + 64, 1);
    lzfse_decoder_state* s = calloc(1, sizeof(*s));
    if (!src || !expected || !out || !s)
        return 2;
    s->src_begin = s->src = src;
    s->src_end = src + packed;
    s->dst_begin = s->dst = out;
    s->dst_end = out + size + 1;
    int status = lzfse_decode(s);
    int ok = status == LZFSE_STATUS_OK && s->end_of_stream && s->src == src + packed && s->dst == out + size &&
             memcmp(out, expected, size) == 0;
    printf("status=%d eos=%d input=%zu/%zu output=%zu/%zu bytes=%s\n", status, s->end_of_stream, (size_t)(s->src - src),
           packed, (size_t)(s->dst - out), size, ok ? "PASS" : "FAIL");
    free(src);
    free(expected);
    free(out);
    free(s);
    return ok ? 0 : 1;
}
