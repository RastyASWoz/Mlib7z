"""Record the installed 7-Zip reference's actual DMG interoperability boundary."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, TOOLS


def main():
    binary = ROOT.parents[2] / "tools/reference-bin/7z.exe"
    cases = json.loads((ROOT / "manifest.json").read_text())["cases"]
    lines = []
    passed = []
    for name, case in cases.items():
        if case["format"] != "Dmg":
            continue
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([str(binary), "x", "-y", "-tDmg", "-o" + folder, str(ROOT / name)],
                                    capture_output=True, text=True, encoding="utf-8", errors="replace")
            actual = {p.relative_to(folder).as_posix(): (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
                      for p in Path(folder).rglob("*") if p.is_file()}
            expected = {n: (v["size"], v["sha256"]) for n, v in case["files"].items()}
            test = subprocess.run([str(binary), "t", "-tDmg", str(ROOT / name)],
                                  capture_output=True, text=True, encoding="utf-8", errors="replace")
            ok = result.returncode == test.returncode == 0 and actual == expected
            if ok:
                passed.append(name)
            lines.append(f"{name}: x={result.returncode} t={test.returncode} content={actual == expected} reference={'PASS' if ok else 'REJECTED'}")
            lines += [line for line in (result.stdout + result.stderr).splitlines() if "Error" in line or "ERROR" in line]
    lines.append(f"Reference content + test passes: {len(passed)}/8: {', '.join(passed)}")
    text = "\n".join(lines) + "\n"
    (ROOT.parents[2] / "docs/archive/validation-reports/2026-10-24-f24/reference-interop.log").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
