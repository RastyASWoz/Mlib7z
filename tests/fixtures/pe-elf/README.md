# PE / ELF physical archive views (F28)

Sixteen files, with encoded / container / item hashes and physical slice
metadata in [manifest.json](manifest.json). [generate.py](generate.py) uses
local Clang / LLD / LLVM tools and independent constructors. Tool hashes,
versions, generated files and reports are retained under
`archive/2026-10-25-f28/tools` at the workspace root.

| Files | Provenance / coverage |
|---|---|
| pe32 / pe64 / arm64 | Clang / LLD real images, initialized / uninitialized data, relocations and useful size versus file alignment |
| resources | LLVM RC / LLD, numeric / named RCDATA and MANIFEST, English / Chinese languages |
| certificate / checksum / gap | Independent certificate-table, checksum and physical-offset changes on the real PE64 image |
| x64.o / x86.o / x64.elf | Clang objects and LLD-linked ELF, code / symbols / DWARF / BSS |
| ppc.o / ppc64.o | Independent valid big-endian ELF32 / ELF64 constructors; LLVM and reference verified |
| segments.elf | Real linked ELF with section table removed, bounded at declared program data |
| extended.elf | Canonical 65,281-section table, extended section count and name-table index 65,280 |
| compressed.elf | Ubuntu LLVM 18 zlib-compressed DWARF on the Clang ELF object |
| ovmf-efi.exe | Frozen real PE content extracted / verified in F27 |

Windows LLVM 20 omits PowerPC code generation and zlib encoding in this build;
the big-endian files are explicitly constructed, and compression uses the
already extracted Ubuntu LLVM 18 tool from F20. These distinctions are not
reported as Clang-generated originals.

Oracle policy:

- Normal ELF and PE sections are constrained by independent headers and LLVM
  section dumps. PE archive view omits file-alignment padding, and `.reloc` /
  `.pdata` use matching directory lengths. ELF `NULL` / `NOBITS` have zero
  physical bytes, not virtual-memory zero fill.
- Reference 7-Zip fully extracts **15/16** cases with matching paths, sizes and
  SHA-256. It reports success for the extended-count case but lists **zero**
  items; that is a tool gap, not a pass. LLVM understands the canonical table,
  and the native test checks every one of the 65,281 entries and known bytes.
  CLI tests select `.text` and walk metadata / `t`, avoiding 65,000 empty disk files.
- Windows `LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE)` / resource APIs independently
  compare the four resource payloads to original inputs. This is a data-only
  operation, not execution. ImageHlp independently checks the PE checksum.
- Python zlib verifies seven compressed DWARF bodies against original sections.
  Their ELF archive view remains the stored compressed representation.
- LLVM objcopy gets an explicit separate output path during validation; its
  rewrite operation must not replace the original validation image (or lose
  certificate data). [validate.py](validate.py) only uses temporary files.

`.items.tsv` and `expected/*.xz` give native tests direct per-item oracles.
PE resources use the reference display-path convention; raw resource bytes are
also constrained by Windows APIs / original source files.

Format references: Microsoft's [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
the System V [ELF header](https://gabi.xinuos.com/elf/02-eheader.html)
and [section definitions](https://gabi.xinuos.com/elf/03-sheader.html).

```powershell
python -B 7z2601-src/test/fixtures/pe-elf/validate.py
ctest --test-dir 7z2601-src/build-core -C Release -R "PeElf|pe_elf|FormatParsers|Cli_corpus" --output-on-failure
```

These are read-only physical views, not binary loaders or a resource editor.
PE icon / bitmap packaging, string / version text conversion, full debug /
overlay / COFF / historical encoding behavior remain open. Current resources
are raw payloads; certificates are opaque table bytes, not authenticated
signatures. ELF relocation / symbol / loading semantics and broader compressed
variants, large-resource policy and platforms remain open. Unnamed ELF items
use numeric indexes. PE rejects unreferenced overlays in its forced raw view;
existing CLI SFX detection keeps its separate behavior. Neither format has a
general strong content CRC; exact positive byte comparisons do not imply
arbitrary corruption detection. C ABI remains deferred.
