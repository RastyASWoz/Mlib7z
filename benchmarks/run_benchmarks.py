#!/usr/bin/env python3
"""Reproduce Mlib7z codec and archive benchmarks using only the Python standard library.

Supports both zero-network deterministic synthetic workloads (default) and real-world
datasets (Silesia Corpus, Linux kernel source tree, safe local high-entropy multi-chunk
files replacing LLM weights, or any user-supplied directory).
"""

import argparse
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile


MIB = 1024 * 1024
PASSWORD = "Mlib7zBenchmark123"

SILESIA_URL = "https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip"
LINUX_KERNEL_URL = "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.1.tar.xz"

FORMAT_CATALOG = [
    ("7z", "7z LZMA2 + AES", "7z", ["-t7z", "-m0=lzma2", "-mhe=on", "-p" + PASSWORD], False, True, False),
    ("7z-split", "7z LZMA2 + AES (split)", "7z", ["-t7z", "-m0=lzma2", "-mhe=on", "-p" + PASSWORD], False, True, True),
    ("zip", "ZIP Deflate", "zip", ["-tzip", "-mm=Deflate"], False, False, False),
    ("zip-aes", "ZIP WinZip-AES", "zip", ["-tzip", "-mm=Deflate", "-mem=AES256", "-p" + PASSWORD], False, True, False),
    ("tar", "TAR", "tar", ["-ttar"], False, False, False),
    ("gz", "GZip", "gz", ["-tgzip"], True, False, False),
    ("xz", "XZ", "xz", ["-txz"], True, False, False),
    ("bz2", "BZip2", "bz2", ["-tbzip2"], True, False, False),
]


def positive_int(value):
    number = int(value)
    if not 1 <= number <= 2147483647:
        raise argparse.ArgumentTypeError("must be between 1 and 2147483647")
    return number


def level_int(value):
    number = int(value)
    if not 0 <= number <= 9:
        raise argparse.ArgumentTypeError("must be between 0 and 9")
    return number


def executable(value):
    path = Path(value).expanduser()
    if path.is_file():
        return path.resolve()
    found = shutil.which(value)
    if found:
        return Path(found).resolve()
    raise argparse.ArgumentTypeError("executable not found: " + value)


def run(exe, args, cwd=None):
    start = time.perf_counter()
    process = subprocess.run(
        [str(exe), *args], cwd=cwd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=3600,
    )
    elapsed = time.perf_counter() - start
    output = process.stdout.decode("utf-8", errors="replace")
    if process.returncode:
        raise RuntimeError("{} {} exited with {}:\n{}".format(
            exe, " ".join(args), process.returncode, output[-6000:]))
    return output, elapsed


def parse_codec(output, bits, iterations):
    # Official Deflate sweeps 22..25. Its Avr/Tot span different workloads;
    # select only size 22. LZMA uses the same row averaging at size 16.
    rows = re.findall(r"^\s*(\d+):([^\r\n]*)", output, re.MULTILINE)
    selected = [row for size, row in rows if int(size) == bits]
    if len(selected) != iterations:
        raise ValueError("expected {} row(s) labelled {}:, got {}".format(
            iterations, bits, len(selected)))
    values = []
    for row in selected:
        fields = [float(field) for field in row.replace("|", " ").split()]
        if len(fields) != 8 or any(not math.isfinite(x) or x < 0 for x in fields):
            raise ValueError("unrecognized benchmark row: " + row)
        result = (fields[0], fields[4], fields[3], fields[7],
                  (fields[3] + fields[7]) / 2)
        if min(result) <= 0:
            raise ValueError("benchmark returned zero throughput/rating")
        values.append(result)
    return [statistics.mean(row[i] for row in values) for i in range(5)]


def codec(tools, iterations, thread_counts):
    rows = []
    records = []
    metrics = ["Compress (KiB/s)", "Decompress (KiB/s)",
               "Compress (MIPS)", "Decompress (MIPS)", "Total (MIPS)"]
    for method, bits in [("LZMA", 16), ("Deflate:x5", 22)]:
        for threads in thread_counts:
            results = []
            for label, exe in tools:
                print("Codec: {} / {} / {}T".format(label, method, threads),
                      file=sys.stderr, flush=True)
                args = ["b", str(iterations), "-mmt" + str(threads)]
                if method != "LZMA":
                    args.append("-mm=" + method)
                if method == "LZMA" or label == "Mlib7z":
                    args.append("-md" + str(bits))
                output, _ = run(exe, args)
                try:
                    results.append(parse_codec(output, bits, iterations))
                except ValueError as error:
                    raise RuntimeError("cannot parse {} {} benchmark: {}\n{}".format(
                        label, method, error, output[-6000:])) from error
            for i, metric in enumerate(metrics):
                row = [method, str(threads), metric, "{:.0f}".format(results[0][i])]
                rec = {"codec": method, "threads": threads, "metric": metric, "mlib7z": results[0][i]}
                if len(results) == 2:
                    ratio = results[0][i] / results[1][i]
                    row += ["{:.0f}".format(results[1][i]), "{:.3f}x".format(ratio)]
                    rec["official"] = results[1][i]
                    rec["ratio"] = ratio
                rows.append(row)
                records.append(rec)
    headers = ["Codec", "Threads", "Metric", "Mlib7z"]
    if len(tools) == 2:
        headers += ["Official 7-Zip", "Throughput/rating ratio (M/O)"]
    return headers, rows, records


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(MIB), b""):
            checksum.update(block)
    return checksum.digest()


def download_file(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    print("Downloading {} -> {}".format(url, dest), file=sys.stderr, flush=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "Mlib7z-Benchmark/1.5"})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out, MIB)
    tmp.replace(dest)
    return dest


def generate_synthetic(root, size_mib):
    source = root / "input"
    source.mkdir(parents=True, exist_ok=True)
    noise = hashlib.shake_256(b"Mlib7z public benchmark v1").digest(MIB // 2)
    text = (b"archive benchmark: C++17 / C ABI / 7z ZIP TAR GZip BZip2 XZ\n"
            * (MIB // 4 // 32 + 1))[:MIB // 4]
    block = noise + text + bytes(range(256)) * (MIB // 4 // 256)
    stream = root / "payload.bin"
    with stream.open("wb") as combined:
        for index in range(4):
            path = source / "part-{}.bin".format(index)
            with path.open("wb") as target:
                for offset in range(size_mib // 4):
                    patch = hashlib.shake_256(
                        "part:{}:mib:{}".format(index, offset).encode("ascii")).digest(8192)
                    data = patch + block[len(patch):]
                    target.write(data)
                    combined.write(data)
    return source, stream


def generate_high_entropy(dest_dir, chunks, chunk_mib):
    """Generate deterministic high-entropy multi-chunk files (safe replacement for LLM weights)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    expected = [dest_dir / "chunk-{:02d}.bin".format(i) for i in range(chunks)]
    if all(p.is_file() and p.stat().st_size == chunk_mib * MIB for p in expected):
        return dest_dir
    print("Generating {} x {} MiB high-entropy chunks in {}".format(chunks, chunk_mib, dest_dir),
          file=sys.stderr, flush=True)
    for idx, path in enumerate(expected):
        with path.open("wb") as target:
            for offset in range(chunk_mib):
                data = hashlib.shake_256(
                    "mlib7z-high-entropy:v1:c{}:m{}".format(idx, offset).encode("ascii")
                ).digest(MIB)
                target.write(data)
    return dest_dir


def prepare_silesia(cache_dir):
    out_dir = cache_dir / "silesia"
    if out_dir.is_dir() and any(out_dir.iterdir()):
        return out_dir
    archive = download_file(SILESIA_URL, cache_dir / "downloads" / "silesia.zip")
    out_dir.mkdir(parents=True, exist_ok=True)
    print("Extracting Silesia Corpus to {}".format(out_dir), file=sys.stderr, flush=True)
    with zipfile.ZipFile(archive, "r") as zf:
        zf.extractall(out_dir)
    return out_dir


def prepare_linux_kernel(cache_dir):
    out_dir = cache_dir / "linux-kernel"
    if out_dir.is_dir() and any(out_dir.iterdir()):
        return out_dir
    archive = download_file(LINUX_KERNEL_URL, cache_dir / "downloads" / "linux-6.12.1.tar.xz")
    out_dir.mkdir(parents=True, exist_ok=True)
    print("Extracting Linux kernel source to {}".format(out_dir), file=sys.stderr, flush=True)
    with tarfile.open(archive, "r:xz") as tf:
        tf.extractall(out_dir)
    return out_dir


def build_stream_tar(source_dir, stream_path):
    """Pack a multi-file directory into a single uncompressed TAR for stream formats (GZip/XZ/BZip2)."""
    with tarfile.open(stream_path, "w") as tf:
        for entry in sorted(source_dir.iterdir()):
            tf.add(entry, arcname=entry.name)
    return stream_path


def collect_hashes(base_dir):
    hashes = {}
    total_bytes = 0
    for p in sorted(base_dir.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(base_dir).as_posix()
            hashes[rel] = digest(p)
            total_bytes += p.stat().st_size
    return hashes, total_bytes


def verify_extracted(destination, expected):
    actual = {p.relative_to(destination).as_posix(): p
              for p in destination.rglob("*") if p.is_file() and not p.is_symlink()}
    if actual.keys() != expected.keys():
        raise RuntimeError("extracted file set differs from input ({} vs {})".format(
            len(actual), len(expected)))
    for name, checksum in expected.items():
        if digest(actual[name]) != checksum:
            raise RuntimeError("extracted SHA-256 differs: " + name)


def prepare_dataset(root, dataset, scale, input_dir, cache_dir, chunks_override, chunk_mib_override):
    if input_dir is not None:
        src = Path(input_dir).expanduser().resolve()
        if not src.is_dir():
            raise RuntimeError("--input-dir is not a directory: " + str(src))
        stream = build_stream_tar(src, root / "input.tar")
        return src, stream, "custom ({})".format(src.name)

    if dataset == "synthetic":
        size_mib = {"quick": 8, "medium": 64, "large": 256}[scale]
        src, stream = generate_synthetic(root, size_mib)
        return src, stream, "synthetic ({} MiB)".format(size_mib)

    if dataset == "high-entropy":
        chunks = chunks_override if chunks_override is not None else 8
        chunk_mib = chunk_mib_override if chunk_mib_override is not None else {
            "quick": 32, "medium": 128, "large": 512}[scale]
        src = generate_high_entropy(
            cache_dir / "high-entropy-{}x{}m".format(chunks, chunk_mib), chunks, chunk_mib)
        stream = src / "chunk-00.bin"
        return src, stream, "high-entropy ({}x{} MiB = {} MiB)".format(
            chunks, chunk_mib, chunks * chunk_mib)

    if dataset == "silesia":
        src = prepare_silesia(cache_dir)
        stream = build_stream_tar(src, root / "silesia.tar")
        return src, stream, "silesia"

    if dataset == "linux-kernel":
        src = prepare_linux_kernel(cache_dir)
        stream = build_stream_tar(src, root / "linux-kernel.tar")
        return src, stream, "linux-kernel"

    if dataset == "realworld":
        silesia_dir = prepare_silesia(cache_dir)
        chunks = chunks_override if chunks_override is not None else 4
        chunk_mib = chunk_mib_override if chunk_mib_override is not None else {
            "quick": 32, "medium": 128, "large": 256}[scale]
        he_dir = generate_high_entropy(
            cache_dir / "high-entropy-{}x{}m".format(chunks, chunk_mib), chunks, chunk_mib)
        combined = root / "realworld"
        combined.mkdir(parents=True, exist_ok=True)
        shutil.copytree(silesia_dir, combined / "silesia")
        shutil.copytree(he_dir, combined / "high_entropy")
        stream = build_stream_tar(combined, root / "realworld.tar")
        return combined, stream, "realworld (silesia + {}x{} MiB high-entropy)".format(chunks, chunk_mib)

    raise RuntimeError("unknown dataset: " + dataset)


def e2e(tools, dataset, scale, iterations, threads, level, selected_formats,
        input_dir, cache_dir, verify, chunks_override, chunk_mib_override, volume_mib):
    cases = [c for c in FORMAT_CATALOG if c[0] in selected_formats]
    rows = []
    records = []
    with tempfile.TemporaryDirectory(prefix="mlib7z-bench-") as temporary:
        root = Path(temporary)
        source_dir, stream_path, dataset_label = prepare_dataset(
            root, dataset, scale, input_dir, cache_dir, chunks_override, chunk_mib_override)
        container_hashes, container_bytes = (
            collect_hashes(source_dir) if verify
            else ({}, sum(p.stat().st_size for p in source_dir.rglob("*") if p.is_file()))
        )
        stream_bytes = stream_path.stat().st_size
        stream_hashes = {stream_path.name: digest(stream_path)} if verify else {}
        top_entries = sorted(p.name for p in source_dir.iterdir())

        for key, name, extension, options, single, encrypted, split in cases:
            payload_mib = (stream_bytes if single else container_bytes) / MIB
            vol_mb = volume_mib if volume_mib is not None else max(4, min(500, int(payload_mib // 3) or 4))
            results = []
            for label, exe in tools:
                print("E2E: {} / {} ({:.1f} MiB{})".format(
                    label, name, payload_mib,
                    ", -v{}m".format(vol_mb) if split else ""),
                      file=sys.stderr, flush=True)
                samples = [[], [], []]
                for _ in range(iterations):
                    work = root / "work"
                    work.mkdir()
                    archive = work / ("payload." + extension)
                    destination = work / "extracted"
                    inputs = [stream_path.name] if single else top_entries
                    cwd = stream_path.parent if single else source_dir
                    extra = ["-v{}m".format(vol_mb)] if split else []
                    args = ["a", str(archive), *options, *extra,
                            "-mx" + str(level), "-mmt" + str(threads), "-y", *inputs]
                    _, elapsed = run(exe, args, cwd)
                    samples[0].append(elapsed)
                    target_archive = (
                        work / (archive.name + ".001")
                        if split and (work / (archive.name + ".001")).is_file()
                        else archive
                    )
                    password = ["-p" + PASSWORD] if encrypted else []
                    _, elapsed = run(exe, ["t", str(target_archive), *password])
                    samples[1].append(elapsed)
                    _, elapsed = run(exe, ["x", str(target_archive), "-y",
                                           "-o" + str(destination), *password])
                    samples[2].append(elapsed)
                    if verify:
                        verify_extracted(destination, stream_hashes if single else container_hashes)
                    shutil.rmtree(work)
                results.append([statistics.mean(values) for values in samples])
            for index, operation in enumerate(["Compress", "Test", "Extract"]):
                elapsed = results[0][index]
                mb_s = payload_mib / elapsed
                row = [name, operation, "{:.4f}".format(elapsed), "{:.2f}".format(mb_s)]
                rec = {
                    "format": key, "label": name, "operation": operation,
                    "size_mib": round(payload_mib, 2),
                    "mlib7z_s": elapsed, "mlib7z_mib_s": mb_s,
                }
                if len(results) == 2:
                    reference = results[1][index]
                    ref_mb_s = payload_mib / reference
                    ratio = elapsed / reference
                    speedup = reference / elapsed
                    row += ["{:.4f}".format(reference), "{:.2f}".format(ref_mb_s),
                            "{:.3f}x".format(ratio), "{:.3f}x".format(speedup)]
                    rec.update({
                        "official_s": reference, "official_mib_s": ref_mb_s,
                        "time_ratio": ratio, "speedup": speedup,
                    })
                rows.append(row)
                records.append(rec)
    headers = ["Format", "Operation", "Mlib7z (s)", "Mlib7z (MiB/s)"]
    if len(tools) == 2:
        headers += ["Official (s)", "Official (MiB/s)", "Time ratio (M/O)", "Speedup (O/M)"]
    return headers, rows, records, dataset_label


def table(headers, rows):
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def main():
    valid_formats = [c[0] for c in FORMAT_CATALOG]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mlib7z", required=True, type=executable, help="Path to Mlib7z 7z CLI")
    parser.add_argument("--official", type=executable, help="Optional path to official 7-Zip CLI")
    parser.add_argument("--suite", choices=["codec", "e2e", "all"], default="all")
    parser.add_argument(
        "--dataset",
        choices=["synthetic", "silesia", "linux-kernel", "high-entropy", "realworld"],
        default="synthetic",
        help="E2E workload source (default: offline synthetic)",
    )
    parser.add_argument("--input-dir", type=Path, help="Benchmark a custom local directory (overrides --dataset)")
    parser.add_argument("--scale", choices=["quick", "medium", "large"], default="quick")
    parser.add_argument("--iterations", type=positive_int, default=3)
    parser.add_argument("--threads", type=positive_int, default=4, help="Thread count for E2E runs (default: 4)")
    parser.add_argument("--level", type=level_int, default=5, help="Compression level 0..9 (default: 5)")
    parser.add_argument(
        "--formats",
        default=",".join(valid_formats),
        help="Comma-separated formats from: " + ",".join(valid_formats),
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path.home() / ".cache" / "mlib7z-bench",
        help="Directory for caching downloaded/generated real-world datasets",
    )
    parser.add_argument("--chunks", type=positive_int, help="Override chunk count for high-entropy/realworld datasets")
    parser.add_argument("--chunk-mib", type=positive_int, help="Override per-chunk size in MiB (e.g. 687 for ~5.4 GiB)")
    parser.add_argument("--volume-mib", type=positive_int, help="Split volume size in MiB for 7z-split (default: auto)")
    parser.add_argument("--no-verify", action="store_true", help="Skip SHA-256 verification of extracted files")
    parser.add_argument("--json-out", type=Path, help="Optional path to save machine-readable JSON results")
    args = parser.parse_args()

    if args.official and args.mlib7z.samefile(args.official):
        parser.error("--official must be a different executable from --mlib7z")

    selected_formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    unknown = [f for f in selected_formats if f not in valid_formats]
    if unknown:
        parser.error("unknown format(s): " + ", ".join(unknown))

    tools = [("Mlib7z", args.mlib7z)]
    if args.official:
        tools.append(("Official 7-Zip", args.official))

    try:
        sections = []
        json_payload = {
            "platform": "{} {}".format(platform.system(), platform.machine()),
            "python": platform.python_version(),
            "iterations": args.iterations,
            "scale": args.scale,
            "threads": args.threads,
            "level": args.level,
            "dataset": str(args.input_dir) if args.input_dir else args.dataset,
        }
        dataset_label = args.dataset
        if args.suite in ("codec", "all"):
            h, r, rec = codec(tools, args.iterations, [1, args.threads] if args.threads != 1 else [1])
            sections.append(("Codec", (h, r)))
            json_payload["codec"] = rec
        if args.suite in ("e2e", "all"):
            h, r, rec, dataset_label = e2e(
                tools, args.dataset, args.scale, args.iterations,
                args.threads, args.level, selected_formats,
                args.input_dir, args.cache_dir.expanduser().resolve(),
                not args.no_verify, args.chunks, args.chunk_mib, args.volume_mib,
            )
            sections.append(("End-to-end ({})".format(dataset_label), (h, r)))
            json_payload["e2e"] = rec
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted; temporary data cleaned up.", file=sys.stderr)
        return 130

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")

    print("# Mlib7z benchmark\n")
    print("Platform: {} {}; Python {}; iterations: {}; scale: {}; threads: {}; level: -mx{}; dataset: {}.\n".format(
        platform.system(), platform.machine(), platform.python_version(),
        args.iterations, args.scale, args.threads, args.level, dataset_label))
    for title, (headers, rows) in sections:
        print("## " + title + "\n")
        table(headers, rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
