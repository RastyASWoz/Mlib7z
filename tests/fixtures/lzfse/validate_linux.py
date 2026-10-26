"""Verify every frame using the separately archived, unmodified Apple decoder."""
import os
from pathlib import Path
import subprocess
from generate_linux import ROOT, TOOLS


def main():
    src = next((TOOLS / "source").iterdir()) / "src"
    binary = TOOLS / "validate-upstream"
    command = ["cc", "-O2", "-I" + str(src), str(ROOT / "validate_upstream.c")]
    command += [str(src / n) for n in ("lzfse_decode_base.c", "lzfse_fse.c", "lzvn_decode_base.c")]
    subprocess.run(command + ["-o", str(binary)], check=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "root/usr/lib/x86_64-linux-gnu"))
    lines = []
    for packed in sorted(ROOT.glob("*.lzfse")):
        expected = ROOT / "expected" / (packed.stem + ".bin")
        result = subprocess.run([str(binary), str(packed), str(expected)], capture_output=True, text=True)
        lines.append(packed.name + ": " + result.stdout.strip())
        if result.returncode:
            raise RuntimeError((packed.name, result.returncode, result.stdout, result.stderr))
        # Empty CLI output is ambiguous / broken in the upstream convenience
        # API; the state-level check above verifies real EOS and consumption.
        if expected.stat().st_size:
            output = TOOLS / ("validated-" + packed.stem + ".bin")
            result = subprocess.run([str(TOOLS / "root/usr/bin/lzfse"), "-decode", "-i", str(packed), "-o", str(output)],
                                    capture_output=True, env=env)
            if result.returncode or output.read_bytes() != expected.read_bytes():
                raise RuntimeError((packed.name, result.returncode, result.stderr))
            lines.append("  packaged CLI decoded bytes: PASS")
    text = "\n".join(lines) + "\n"
    (ROOT.parents[2] / "docs/archive/validation-reports/2026-10-24-f24/upstream-interop.log").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
