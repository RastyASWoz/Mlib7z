# Independent Zstandard fixtures

Generated locally with Python 3.14's standard-library `compression.zstd`, with checksums enabled. `manifest.json` records generator version, encoded hashes, decoded lengths and decoded hashes.

- `empty.zst`: empty frame.
- `repeated.zst`: `b'Mlib7z zstd data\x00' * 120000`.
- `raw.zst`: 270,007 bytes from `random.Random(111).randbytes(270007)`.
- `concatenated.zst`: concatenation of empty, repeated and raw frames.
- `skippable.zst`: skippable frame containing `b'ignored'`, followed by the repeated frame.

Tests use both the reference 7-Zip executable and the new decoder, without requiring Python 3.14 at test runtime. Creation is deliberately unavailable, matching the original decoder-only backend; invalid raw-data writer fallback was removed.
