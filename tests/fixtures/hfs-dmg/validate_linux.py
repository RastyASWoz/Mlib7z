"""Independent read-only fsck and dmg2img conversion of self-owned images."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f23/tools/root"


def main():
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"))
    cases=json.loads((ROOT/"manifest.json").read_text())["cases"]
    for name in ("plus.hfs","hfsx.hfs","small-block.hfs","empty.hfs"):
        path=ROOT/name;before=hashlib.sha256(path.read_bytes()).hexdigest()
        result=subprocess.run([str(TOOLS/"sbin/fsck.hfsplus"),"-fn",str(path)],env=env,capture_output=True)
        assert result.returncode==0,result.stdout+result.stderr
        assert hashlib.sha256(path.read_bytes()).hexdigest()==before
        print(name+": fsck catalog / overflow / hierarchy / allocation bitmap OK, unchanged")
    for name,case in cases.items():
        if case["format"]!="Dmg":continue
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/"disk"
            result=subprocess.run([str(TOOLS/"usr/bin/dmg2img"),"-s",str(ROOT/name),str(output)],env=env,capture_output=True)
            if result.returncode:raise RuntimeError((name,result.returncode,result.stdout+result.stderr))
            expected=(ROOT/case["image"]).read_bytes()
            if name=="multi.dmg":expected+=(ROOT/"free.raw").read_bytes()
            actual=output.read_bytes()
            assert actual==expected,(name,len(actual),len(expected))
        print(name+": dmg2img full decoded image bytes OK")


if __name__=="__main__":main()
