"""Shared independent oracles for CLI tests (no C ABI dependency)."""
import hashlib
import subprocess
from pathlib import Path


def run(binary, *args, cwd=None, timeout=120):
    return subprocess.run([str(binary), *map(str, args)], cwd=cwd,
                          capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)


def tree(directory):
    """Exact relative paths, lengths and hashes; extra files are failures too."""
    return {p.relative_to(directory).as_posix(): (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(Path(directory).rglob("*")) if p.is_file()}


def diagnostics(result):
    return f"exit={result.returncode}\n{result.stdout}\n{result.stderr}"
