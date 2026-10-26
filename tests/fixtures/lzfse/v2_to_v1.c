/* Test tool only: expand upstream LZFSE v2 headers into the legacy v1 layout.
   Includes the separately archived upstream source, never Mlib7z's decoder. */
#include "lzfse_decode_base.c"
#include <stdio.h>
int main(int argc, char** argv) {
    if (argc != 3)
        return 1;
    FILE* input = fopen(argv[1], "rb");
    if (!input)
        return 2;
    fseek(input, 0, SEEK_END);
    long length = ftell(input);
    rewind(input);
    if (length < 0 || length > (256L << 20))
        return 3;
    uint8_t* bytes = malloc((size_t)length);
    if (!bytes || fread(bytes, 1, (size_t)length, input) != (size_t)length)
        return 4;
    fclose(input);
    FILE* output = fopen(argv[2], "wb");
    if (!output)
        return 5;
    size_t at = 0;
    while (at < (size_t)length) {
        if ((size_t)length - at < 4)
            return 6;
        uint32_t magic = load4(bytes + at);
        size_t header = 0, payload = 0;
        if (magic == LZFSE_ENDOFSTREAM_BLOCK_MAGIC) {
            fwrite(bytes + at, 1, 4, output);
            at += 4;
            break;
        }
        if (magic == LZFSE_COMPRESSEDV2_BLOCK_MAGIC) {
            if ((size_t)length - at < 32)
                return 7;
            const lzfse_compressed_block_header_v2* source = (const void*)(bytes + at);
            header = lzfse_decode_v2_header_size(source);
            if (header < 32 || header > (size_t)length - at)
                return 8;
            lzfse_compressed_block_header_v1 expanded;
            if (lzfse_decode_v1(&expanded, source))
                return 9;
            payload = expanded.n_payload_bytes;
            if (payload > (size_t)length - at - header)
                return 10;
            fwrite(&expanded, 1, sizeof(expanded), output);
            fwrite(bytes + at + header, 1, payload, output);
        } else {
            if ((size_t)length - at < 8)
                return 11;
            if (magic == LZFSE_UNCOMPRESSED_BLOCK_MAGIC) {
                header = 8;
                payload = load4(bytes + at + 4);
            } else if (magic == LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC) {
                if ((size_t)length - at < 12)
                    return 12;
                header = 12;
                payload = load4(bytes + at + 8);
            } else
                return 13;
            if (header + payload > (size_t)length - at)
                return 14;
            fwrite(bytes + at, 1, header + payload, output);
        }
        at += header + payload;
    }
    fclose(output);
    free(bytes);
    return at == (size_t)length ? 0 : 15;
}
