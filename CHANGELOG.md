# Changelog

Notable changes follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.5.0] - 2026-12-06

### Added

- CI builds and packages for Windows x64, Linux x64 (GCC and Clang) and macOS
  arm64, with a Clang ASan/UBSan job and strict LSan checks for native tests.
- `mlib7z_version()` and synchronized public version macros for runtime/header
  version queries; installed `mlib7z.pc` for C-ABI consumers using pkg-config.
- Standalone, standard-library-only `benchmarks/` codec and end-to-end runners,
  optional official 7-Zip comparisons, bilingual READMEs and community guides.

### Changed

- Linux GCC/Clang build support, optional UASM/ASMC ELF64 LZMA decoder assembly,
  and POSIX file I/O paths; portable C decoding remains available.
- FFmpeg-style opt-in license profiles: MIT core by default (six core formats,
  Public Domain/BSD algorithms), optional LGPL-2.1-or-later extended formats,
  and independent unRAR decoding with its additional restrictions.
- Project, C header, CLI banner and CI package checks aligned to 1.5.0.
- Project-relative CMake paths for embedding through FetchContent.

### Fixed

- DeflateEncoder ownership cycles that retained encoder resources, identified
  during Clang ASan/UBSan/LSan validation.

## [1.4.0] - 2026-12-03

### Changed

- Parallel Deflate block compression, bounded ZIP scheduling with 64-file
  batches, and multithreaded GZip compression.
- `7z a -mmtN` control and O(N log N) archive transaction indexing.
- Deduplicated main/tag CI runs and parallel test execution.

### Fixed

- Prompt cancellation of stored-Deflate decoding with active progress callbacks.

## [1.3.0] - 2026-12-02

### Changed

- Streaming concurrent ZIP extraction, independent input-handle cloning,
  direct concurrent writes and adaptive progress throttling.

## [1.2.0] - 2026-11-29

### Added

- Archive transactions and volume detection improvements.

### Changed

- Codec performance improvements and published benchmark comparisons.

### Fixed

- Format detection preserves archive content errors before extension fallback.

## [1.1.0] - 2026-11-24

### Added

- C-ABI creation/extraction options, integrity testing and item metadata.
- Split archive writing and volume completeness checks.

## [1.0.0] - 2026-10-26

### Added

- Initial modern C++17 archive library, C ABI and CLI release with CMake
  packaging and automated tests.

Historical summaries cover the six core formats and shared infrastructure.
They are based on the repository's annotated release tags and tagged commits;
the linked releases contain the full original notes.

[1.5.0]: https://github.com/RastyASWoz/Mlib7z/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/RastyASWoz/Mlib7z/releases/tag/v1.4.0
[1.3.0]: https://github.com/RastyASWoz/Mlib7z/releases/tag/v1.3.0
[1.2.0]: https://github.com/RastyASWoz/Mlib7z/releases/tag/v1.2.0
[1.1.0]: https://github.com/RastyASWoz/Mlib7z/releases/tag/v1.1.0
[1.0.0]: https://github.com/RastyASWoz/Mlib7z/releases/tag/v1.0.0
