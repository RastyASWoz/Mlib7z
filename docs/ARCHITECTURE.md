# Architecture Charter

[English](ARCHITECTURE.md) | [中文说明](ARCHITECTURE_zh.md)

**Version**: 1.0  
**Scope**: Architectural principles, layer boundaries, and structural constraints for Mlib7z.

---

## 1. Layered Architectural Model

Mlib7z is organized into four strictly decoupled layers. Dependency flow is strictly unidirectional, flowing from higher-level consumers to low-level algorithm implementations. Circular dependencies and cross-layer bypassing are prohibited.

```text
+-------------------------------------------------------------+
|                      External Consumers                     |
|           C++ Applications / Rust / Python / Go / C#        |
+------------------------------+------------------------------+
                               |
            +------------------+------------------+
            |                                     |
            v                                     v
+-------------------------------+   +-------------------------+
|     L3-A: 7z CLI Executable   |   |   L3-B: Pure C-ABI FFI  |
| - Command switch parsing      |   | - Opaque handle paradigm|
| - Standard terminal telemetry |   | - Zero exception escape |
| - Thin wrapper over L2 facade |   | - Dynamic export library|
+---------------+---------------+   +-------------+-----------+
                |                                 |
                +----------------+----------------+
                                 |
                                 v
+-------------------------------------------------------------+
|                   L2: Modern C++17 Facade                   |
|                   (namespace mlib7z::Archive)               |
| - Resource lifecycle management via RAII                    |
| - Value semantics with Result<T> error propagation          |
| - Stream format sniffing via FormatDetector                 |
| - Transactional file operations (ArchiveTransaction)        |
| - Fine-grained synchronous progress and cancellation        |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|               L1: Core Engine SPI (lib7z_core)              |
| - Archive handlers (ArchiveReader, ArchiveWriter interfaces)|
| - Codec registry and cross-platform iconv charset support   |
| - File streaming abstractions and long-path normalization   |
| - Linkage anchor propagation for static registry objects    |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|            L0: C Algorithm Backend (third_party/7z-algo)    |
| - Optimized C89 algorithms (LZMA, LZMA2, Deflate, BZip2)    |
| - Platform-specific assembly routines (x86_64, ARM64)       |
| - Zero C++ standard library or filesystem dependencies      |
+-------------------------------------------------------------+
```

---

## 2. Responsibilities and Layer Boundaries

### 2.1 L2 Facade vs. L1 Engine (SPI)
- **L1 Engine (SPI)**: Implements internal archive container parsing, stream decoding, and codec management. It retains pull-based stream interfaces for engine-level extensibility.
- **L2 Facade (`mlib7z::Archive`)**: Serves application developers by encapsulating complex internal streaming mechanics into idiomatic C++17 abstractions:
  - Validates relative paths against directory traversal attacks (`../`).
  - Ensures atomic output creation and rollback on error.
  - Normalizes Windows extended-length paths (`\\?\`) for paths exceeding `MAX_PATH`.
  - Reconstructs file timestamps, POSIX permission bits, and symbolic/hard links.
  - Exposes flexible overwrite conflict resolution policies (Always, Skip, RenameOutput, RenameExisting).

### 2.2 L3-A CLI Decoupling
- The CLI frontend (`src/7z/`) is strictly a consumer of the L2 facade.
- It contains no private format-sniffing, extraction algorithms, or compression state logic.
- Its responsibilities are limited to command line switch parsing, console telemetry, exit code translation, and invoking L2 facade interfaces.

### 2.3 L3-B Cross-Language C-ABI (`lib7z_ffi`)
- The C-ABI layer (`src/lib7z_ffi/`) wraps L2 facade operations directly.
- All functions are declared with C linkage (`extern "C"`).
- Opaque pointers (`mlib7z_archive_t`) are used to completely hide C++ object layouts and types.
- Every exported function includes an exhaustive `try/catch` barrier to guarantee zero C++ exception leakage into foreign calling runtimes.
- Memory allocated by the library is released via an explicit symmetrical deallocator (`mlib7z_free_memory`).

---

## 3. Format Scope and Maintenance Policy

Engineering focus is strictly partitioned between active formats and read-only legacy formats:

1. **Active Core Formats (Full Support & Testing)**:
   - Containers: `7z`, `ZIP`, `TAR`.
   - Compression Streams: `GZip`, `BZip2`, `XZ`.
   - Verified via unit tests, integration tests, fuzzing regression, and extreme boundary validation.

2. **Preserved Read-Only Formats (Maintenance Mode)**:
   - Formats: `RAR` (RAR4/RAR5), `Zstd`, `CAB`, `ISO`, `WIM`, `DMG`, `DEB`, `RPM`.
   - Existing decoding implementations are preserved as read-only. Unsolicited architectural changes or format expansions are out of scope.
