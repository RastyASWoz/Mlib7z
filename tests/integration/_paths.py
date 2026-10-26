"""Select explicit Mlib7z artifacts without searching historical build trees."""
import os
import sys
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parents[2]


def require_file(path, description):
    path = Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"{description} does not exist: {path}; build it or select MLIB7Z_BIN_DIR explicitly")
    return path


def binary_dir():
    default = SOURCE_DIR / "build-clean"
    if os.name == "nt":
        default /= "Release"
    return Path(os.environ.get("MLIB7Z_BIN_DIR", default)).resolve()


def require_cli():
    return require_file(binary_dir() / ("7z.exe" if os.name == "nt" else "7z"), "Mlib7z CLI")


def require_library(explicit=None):
    name = "lib7z_ffi.dll" if os.name == "nt" else (
        "liblib7z_ffi.dylib" if sys.platform == "darwin" else "liblib7z_ffi.so")
    return require_file(explicit or binary_dir() / name, "Mlib7z C ABI library")


def require_reference():
    return require_file(SOURCE_DIR / "tools" / "reference-bin" / "7z.exe", "Reference 7-Zip")
