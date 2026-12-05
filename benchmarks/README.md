# Mlib7z Benchmarks

`run_benchmarks.py` reproduces Mlib7z codec (`7z b`) and end-to-end archive benchmarks across Windows, Linux, and macOS using only the Python 3 standard library.

## Quick Start (Offline Synthetic Workload)

```sh
# Standalone Mlib7z run
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z

# Side-by-side comparison against official 7-Zip
python3 benchmarks/run_benchmarks.py \
  --mlib7z ./build/7z \
  --official /path/to/official/7z \
  --scale medium \
  --iterations 3
```

## Real-World & High-Entropy Datasets

For real-world comparisons (inspired by ArchiveBench multi-corpus testing), pass `--dataset` or `--input-dir`:

| Mode | Source | Purpose |
|---|---|---|
| `--dataset synthetic` *(default)* | Offline deterministic SHAKE-256 + structured text (`8 / 64 / 256 MiB`) | Zero-network quick reproduction |
| `--dataset silesia` | Auto-downloads public [Silesia Corpus](https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip) (~202 MiB, cached in `--cache-dir`) | Industry-standard mixed real-world files |
| `--dataset linux-kernel` | Auto-downloads public Linux 6.12 LTS source tarball | Many-small-files stress test |
| `--dataset high-entropy` | Deterministic local `8 × 32/128/512 MiB` SHAKE-256 high-entropy chunks (customizable via `--chunks` and `--chunk-mib`, e.g. `8 × 687 MiB ≈ 5.4 GiB`) | Safe, license-free replacement for large LLM weight files |
| `--dataset realworld` | Combines Silesia + 4 high-entropy chunks | Balanced real-world + incompressible mix |
| `--input-dir /path/to/dir` | Any local directory | Measure performance on your own project/data |

### Useful Options

```sh
# Compare on Silesia Corpus with 8 threads, level -mx5, saving JSON output
python3 benchmarks/run_benchmarks.py \
  --mlib7z ./build/7z \
  --official /path/to/official/7z \
  --suite e2e \
  --dataset silesia \
  --threads 8 \
  --level 5 \
  --formats 7z,zip,zip-aes,gz,xz,bz2 \
  --json-out bench-silesia.json

# Test large split-volume high-entropy throughput (e.g. 8 x 512 MiB = 4 GiB, 500 MiB volumes)
python3 benchmarks/run_benchmarks.py \
  --mlib7z ./build/7z \
  --official /path/to/official/7z \
  --suite e2e \
  --dataset high-entropy \
  --scale large \
  --formats 7z,7z-split,zip \
  --volume-mib 500 \
  --iterations 1
```

Downloaded and generated real-world datasets are cached under `~/.cache/mlib7z-bench` (override with `--cache-dir`). All extracted outputs are verified with SHA-256 unless `--no-verify` is specified.
