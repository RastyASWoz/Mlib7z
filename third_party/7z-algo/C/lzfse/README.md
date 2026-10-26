# Private LZFSE decoder backend

Decoder-only subset of [Apple LZFSE](https://github.com/lzfse/lzfse), commit
`e634ca58b4821d9f3d560cdc6df5dec02ffc93fd`. Original BSD license is in
[LICENSE](LICENSE). [upstream.json](upstream.json) records the source archive
and original / vendored file hashes; [upstream.patch](upstream.patch) records
the local changes. The untouched source archive and tools are retained under
`archive/2026-10-24-f24/tools` at the workspace root.

Only `lzfse_decode_base.c`, `lzfse_fse.c`, and `lzvn_decode_base.c` are compiled,
as C11 into the existing static algorithm library. Encoder translation units,
upstream command line / public buffer APIs and a shared library are not built.
This private C backend does not change the public Mlib7z C ABI.

Local changes:

- Explicit narrowing casts and signedness fixes retain MSVC `/W4 /WX`.
  Computed-goto labels are emitted only for the compilers that use them.
- Nonzero frequency tables must be normalized. All-zero tables can only reuse
  previously initialized tables when symbols are required. Each codec call has
  fresh state, so omitted tables cannot inherit another stream's state.
- Literal references stay within the declared literal count, a multiple of
  four, with at most three padding literals left after the matches.

The C++ wrapper validates the complete frame layout, per-block decoded lengths,
EOS and consumed input before writing output. It retains history / table state
across blocks within one call. Input and decoded output each have a 256 MiB cap;
this is a buffered decoder, not the project's eventual large-stream policy.
It is currently validated on Windows x64; broader platform / endian coverage
remains a project TODO.
