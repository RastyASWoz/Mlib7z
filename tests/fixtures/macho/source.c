const unsigned char blob[1000123] = {1, 2, 3, 4};
int initialized = 17;
int zeros[4096];
int entry(void) {
    return blob[0] + initialized + zeros[0];
}
