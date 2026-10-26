"""Use GNU parted independently to inspect the 512-byte Writer partition map."""
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]
TOOLS = SOURCE.parent / "docs/archive/historical-backups/2026-10-24-f19/tools/root"


def main():
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "usr/lib/x86_64-linux-gnu"))
    paths = [ROOT / "parted.apm", SOURCE / "build-clean/swf-apm-writer-check/writer-512.apm"]
    for path in paths:
        result = subprocess.run([str(TOOLS / "usr/sbin/parted"), "-m", "-s", str(path), "unit", "B", "print"], env=env, capture_output=True)
        assert result.returncode == 0, result.stdout + result.stderr
        output = result.stdout.decode()
        assert ":mac:" in output
        data = path.read_bytes(); count = int.from_bytes(data[516:520], "big")
        entries = {}
        for index in range(count):
            at = (index + 1) * 512
            name = data[at + 16:at + 48].split(b"\0")[0].decode()
            entries[name] = (int.from_bytes(data[at + 8:at + 12], "big") * 512, int.from_bytes(data[at + 12:at + 16], "big") * 512)
        found = False
        for line in output.splitlines():
            fields = line.rstrip(";").split(":")
            if fields[0].isdigit() and len(fields) >= 6:
                name = fields[5]
                if name not in entries: continue
                start, size = entries[name]
                assert fields[1] == str(start) + "B" and fields[3] == str(size) + "B"
                found = True
        assert found
        print(path.name + ": GNU parted label / offsets / lengths OK")


if __name__ == "__main__": main()
