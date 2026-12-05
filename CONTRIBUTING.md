# Contributing

Development currently focuses on 7z, ZIP, TAR, GZip, BZip2 and XZ. Keep changes
within these six formats or their shared infrastructure. Describe the problem,
expected behavior and a minimal reproducer in an issue or pull request. Report
security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Build and test

Requirements: CMake 3.16+, a C++17 compiler, Python 3 for tests, and Git.
CI exercises MSVC on Windows x64, GCC/Clang on Linux x64 and Apple Clang on
macOS arm64. Ninja is optional. Use the same compiler/toolchain for the library
and consumers of its static C++ archives, particularly when LTO is enabled.

Windows (Visual Studio 2022 with Desktop development with C++):

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release -L common --output-on-failure --parallel 4
```

Linux / macOS (GCC or Clang; install Xcode command-line tools on macOS):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON
cmake --build build --parallel 4
ctest --test-dir build -L common --output-on-failure --parallel 4
```

On Linux, GCC/Clang LTO requires matching binutils or LLVM tooling; install LLD
for Clang and use `LDFLAGS=-fuse-ld=lld` when configuring. Optional Linux x64
assembly uses `uasm` or `asmc` on PATH. Windows x64 uses MASM; ARM64 uses the
platform assembler. `-DUSE_ASM_OPT=OFF` selects portable C decoding. Consult
[benchmarks/README.md](benchmarks/README.md) for performance measurements.

## Clang sanitizers (Linux)

Use a separate build with assembly and LTO disabled so sanitizer instrumentation
covers the portable implementation. Install Clang, its runtime package and
Ninja. This configuration follows the Linux sanitizer CI job:

```sh
export CC=clang CXX=clang++
export CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -shared-libasan"
export CXXFLAGS="$CFLAGS"
asan_runtime=$(clang -print-file-name=libclang_rt.asan-x86_64.so)
export LD_LIBRARY_PATH="$(dirname "$asan_runtime")${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMLIB7Z_ENABLE_LTO=OFF -DUSE_ASM_OPT=OFF \
  -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON
cmake --build build-asan --parallel 4
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
export LSAN_OPTIONS=exitcode=23
ctest --test-dir build-asan -L common --output-on-failure --parallel 4 \
  -E '^(SdkInstalledConsumer|test_smoke_c_abi|test_python_binding)$'
ctest --test-dir build-asan -R '^FfiC$' --output-on-failure
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 LD_PRELOAD="$asan_runtime" \
  ctest --test-dir build-asan -L common --output-on-failure --parallel 4 \
  -R '^(SdkInstalledConsumer|test_smoke_c_abi|test_python_binding)$'
```

Native tests run with leak detection enabled. Python host tests preload the
matching ASan runtime and disable leak reporting for the host process, while
retaining address/undefined-behavior checks. The `common` suite includes the
standalone fuzz-seed regression runner; libFuzzer sources are in `tests/fuzzing/`.

## Code and license review

- Follow C++17, RAII, existing `Result<T>` error returns and the repository's
  `.clang-format`. Format changed C/C++ files with `clang-format -i path/to/file`.
  Keep exceptions from escaping C-ABI entry points.
- Add a focused reproducer for a bug or changed API contract, then run the
  `common` suite. Include the commands and their outcomes in the pull request.
- Both `MLIB7Z_ENABLE_EXTENDED_FORMATS` and `MLIB7Z_ENABLE_UNRAR` default to
  `OFF`: the default binary is the MIT core with Public Domain/BSD algorithms.
  Extended formats add LGPL-2.1-or-later components; unRAR independently adds
  LGPL components and unRAR restrictions. Do not move these components into
  the default build or remove their notices.
- New dependencies need attribution and a compatible license. Read [LICENSE](LICENSE)
  and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) before changing source
  selection, install rules or distribution packages.
