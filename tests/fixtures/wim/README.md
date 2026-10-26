# Independent WIM / ESD fixtures

The six checked-in images were created by **wimlib-imagex 1.14.5**, downloaded from the [official release archive](https://wimlib.net/downloads/wimlib-1.14.5-windows-x86_64-bin.zip). The tool is used only to generate fixtures; Mlib7z does not link to wimlib. Runtime tests need Python and the existing reference 7-Zip, not wimlib.

`generate.py` defines every source byte. The image contains branch instructions, seeded random and repetitive data, two files with identical content, empty files / directories, Unicode names and 1 / 2 / 17-byte files. Original file mtime is Unix time 1600000000. Captured creation times and XML times can vary, so regenerated archive bytes need not be identical. The manifest records each checked-in image hash and every expected decoded path / length / SHA-256.

| Fixture | Configuration |
|---|---|
| `none.wim` | Uncompressed WIM 1.13 |
| `xpress.wim` | XPRESS, 32 KiB chunks |
| `lzx.wim` | LZX, 32 KiB chunks |
| `lzms.wim` | Non-solid LZMS, 32 KiB chunks, version 0.14 |
| `solid.esd` | Solid LZMS, 64 KiB solid chunks |
| `multi.wim` | XPRESS, two images; the second adds `image-two.txt` |

All captures use `--no-acls --check --threads=1`. The multi-image expected tree includes `1/`, `2/` and `[1].xml`; the latter is the raw XML resource from the generated image and is independently compared with the reference CLI output. Tests assert the real compression flags, compare both decoders with the known file manifest and check mtime. Repeated content shares resource references, as expected for WIM deduplication.

Regenerate from the workspace root, supplying any compatible external executable:

```powershell
python -B 7z2601-src/test/fixtures/wim/generate.py archive/2026-10-22-f4/wimlib-generator/1.14.5/wimlib-imagex.exe
```

The local downloaded package, executable, license files and hashes are retained under `archive/2026-10-22-f4/` for provenance, outside the active source / build. No binary from that archive is called by CTest. The generator executable SHA-256 is also in `manifest.json`.

These fixtures do not establish SWM support, old WIM version support, or correct restoration of ACLs, hardlinks, alternate data streams and reparse points. The current Reader buffers resources / solid runs in memory; large image resource bounds remain work for the main TODO.
