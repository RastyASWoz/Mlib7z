# LZFSE / UDIF fixtures (F24)

Ten raw codec frames and eight method `0x80000007` UDIF DMGs. Payload sizes,
SHA-256 values and block layouts are recorded in [manifest.json](manifest.json).

| Frames | Coverage |
|---|---|
| empty / tiny | valid empty and three-byte RAW blocks with EOS |
| raw | independently constructed 32 KiB RAW frame |
| lzvn | packaged encoder's 2 KiB LZVN block |
| v2 / large / hfs | FSE v2, multiple blocks / history, 16 MiB real HFS+ volume |
| v1 | v2 headers expanded by a separate, untouched upstream header parser |
| mixed | RAW + FSE v2 + LZVN in one framed stream |
| reuse | second v2 block omits frequency tables, reusing the first block's tables |

Nonempty compressed frames use Debian / Ubuntu `lzfse 1.0-1` with
`liblzfse1 1.0-1`, extracted locally without installing. RAW / empty / mixed /
reuse frames and UDIF metadata are independently constructed. The archived
upstream source is pinned to Apple commit
`e634ca58b4821d9f3d560cdc6df5dec02ffc93fd`; the modern core uses a separately
vendored decoder subset with documented checks. Source archives, binaries and
the separately compiled v1 adapter are in `archive/2026-10-24-f24/tools` at the
workspace root. [Generator](generate_linux.py) and [v1 adapter](v2_to_v1.c)
preserve the recipes. HFS payload reads the frozen F23 `plus.hfs` unchanged.

All ten streams are byte-checked using the **unmodified upstream state API**,
including complete input / EOS and the empty output. All nine nonempty streams
are additionally byte-checked by the packaged CLI. These tools share the Apple
algorithm lineage; they are separate builds, not independent algorithms.
The upstream CLI convenience API mishandles empty output, so it is not used
as the empty-stream oracle. See [validator](validate_linux.py) and
[state checker](validate_upstream.c).

Reference 7-Zip 26.01 independently extracts / tests four DMGs: LZVN,
v2, large and HFS. It rejects v1 as Unsupported Method and RAW / mixed / reuse as
Data Error. Those four are validated against the separate original Apple
decoder and exact known bytes; they are **not** counted as reference passes.
The RAW rejection occurs despite matching extracted bytes; a nonzero exit is
not counted as a pass. All eight DMGs are content-checked by the new CLI. The HFS partition is then
independently extracted by both CLIs to verify the nested files.

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/lzfse/generate_linux.py
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/lzfse/validate_linux.py
python -B 7z2601-src/test/fixtures/lzfse/validate_reference.py
ctest --test-dir 7z2601-src/build-core -C Release -R "Lzfse|lzfse" --output-on-failure
```

These samples validate codec reading and UDIF integration, not a standalone
LZFSE archive handler or Writer. Arbitrary corruption without an outer content
checksum is not guaranteed detectable. Streaming / larger buffers and the
remaining advanced DMG features remain open; C ABI design is deferred.
