# Archive fuzzing

`fuzz_archive.cpp` exports `LLVMFuzzerTestOneInput` for 7z, ZIP and TAR memory
opening, up to eight metadata queries, and extraction of small entries. Inputs
are limited to 1 MiB; extraction candidates are limited to 4 KiB. Later solid
7z entries are skipped to avoid decoding large preceding files. The facade
rejects declared memory output above 1 GiB and bounds writes, returning
`OutOfMemory` without replacing the caller's buffer.

## Regression mode

The default build supplies a standalone `main()` and generates a deterministic
corpus using Python's standard library. The corpus contains valid Copy 7z,
stored/deflated ZIP and USTAR archives, plus empty and truncated inputs. The
runner also checks that all four valid seeds expose and extract `seed.txt`.

From the repository root:

```sh
cmake --build build-clean --config Release --target test_fuzz_smoke test_extreme_boundaries
ctest --test-dir build-clean -C Release -R 'test_fuzz_smoke|test_extreme_boundaries' --output-on-failure
```

To regenerate seeds independently:

```sh
python tests/fuzzing/build_corpus.py build-clean/tests/fuzz-corpus
```

## LLVM libFuzzer mode

Use a separate Clang build and instrument both libraries as well as the harness.
On Linux, with Clang, compiler-rt, CMake, Ninja and Python installed:

```sh
cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTS=OFF -DBUILD_7Z_CLI=OFF -DBUILD_LIB7Z_FFI=OFF \
  -DUSE_ASM_OPT=OFF -DZ7_LZMA_DEC_OPT=OFF \
  '-DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer' \
  '-DCMAKE_CXX_FLAGS=-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer' \
  '-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined'
cmake --build build-fuzz --target lib7z_core
clang++ -std=c++17 -g -O1 -fno-omit-frame-pointer \
  -fsanitize=fuzzer,address,undefined -DLIB7Z_FUZZING_ENGINE -Iinclude \
  tests/fuzzing/fuzz_archive.cpp build-fuzz/liblib7z_core.a \
  build-fuzz/liblib7z_algo.a -pthread -ldl -o build-fuzz/fuzz_archive
python tests/fuzzing/build_corpus.py build-fuzz/fuzz-corpus
mkdir -p build-fuzz/fuzz-artifacts
build-fuzz/fuzz_archive build-fuzz/fuzz-corpus \
  -max_len=1048576 -timeout=10 -rss_limit_mb=2048 \
  -max_total_time=60 -artifact_prefix=build-fuzz/fuzz-artifacts/
```

`LIB7Z_FUZZING_ENGINE` excludes the standalone main; libFuzzer supplies its own.
`LIB7Z_FUZZ_SMOKE` keeps the CTest main available in ASan regression builds.
Preserve crash artifacts and replay a specific input by passing its filename to
`fuzz_archive`. Continuous fuzzing mutates the corpus, so keep campaigns in the
build directory rather than the source tree.

On Windows, use a separate Clang build with ASan, a static CRT
(`-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`), and nonincremental linking.
The regular MSVC `/MD` Release libraries cannot be reused for that build;
see the [LLVM Windows requirements](https://llvm.org/docs/LibFuzzer.html#q-does-libfuzzer-support-windows).
