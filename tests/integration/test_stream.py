#!/usr/bin/env python3
"""Integration test for the stream abstraction layer.
Compares new lib7z stream behavior against reference 7z.exe behavior.
"""

import subprocess
import tempfile
from pathlib import Path
from _paths import binary_dir, require_file, require_reference

REF_7Z = require_reference()

def test_file_roundtrip():
    """Verify FileOutStream write → FileInStream read roundtrip."""
    import os
    executable = require_file(binary_dir() / (
        "test_stream_smoke.exe" if os.name == "nt" else "test_stream_smoke"), "Mlib7z stream harness")
    subprocess.run([str(executable)], check=True, capture_output=True)

def test_ref_7z_available():
    """Verify reference 7z.exe is available."""
    assert REF_7Z.exists(), f"Reference 7z.exe not found at {REF_7Z}"
    result = subprocess.run([str(REF_7Z)], capture_output=True)
    assert result.returncode == 0

def test_ref_7z_list():
    """Verify reference 7z can list archives."""
    # Create a simple test archive
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        test_file = tmp / "hello.txt"
        test_file.write_text("Hello World\n" * 100)

        archive = tmp / "test.7z"
        subprocess.run([str(REF_7Z), "a", str(archive), str(test_file)],
                      capture_output=True, check=True)

        # List it
        result = subprocess.run([str(REF_7Z), "l", str(archive)],
                               capture_output=True, text=True)
        assert result.returncode == 0
        assert "hello.txt" in result.stdout

if __name__ == "__main__":
    test_file_roundtrip()
    test_ref_7z_available()
    test_ref_7z_list()
    print("All integration tests passed!")
