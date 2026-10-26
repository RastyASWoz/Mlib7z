"""Independent ARJ / msexpand checks of valid samples and known tool boundary failures."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-24-f21/tools/root/usr/bin"


def main():
    cases = json.loads((ROOT/"manifest.json").read_text())["cases"]
    for name,case in cases.items():
        path=ROOT/name
        if case["format"]=="Arj":
            with tempfile.TemporaryDirectory() as temporary:
                result=subprocess.run([str(TOOLS/"arj"),"x","-y",str(path)],cwd=temporary,capture_output=True)
                if name=="empty.arj":
                    assert result.returncode==1 and b"0 file(s)" in result.stdout
                    assert not any(Path(temporary).rglob("*"))
                    print("empty.arj: constructor + reference CTest; ARJ CLI reports no files (exit 1)")
                    continue
                assert result.returncode==0,result.stdout+result.stderr
                actual={p.relative_to(temporary).as_posix():p.read_bytes() for p in Path(temporary).rglob("*") if p.is_file()}
                assert actual=={filename:(ROOT/"expected"/filename).read_bytes() for filename in case["files"]},name
                for filename in case["files"]:
                    assert int((Path(temporary)/filename).stat().st_mtime)==1600000000,(name,filename)
        else:
            result=subprocess.run([str(TOOLS/"msexpand")],input=path.read_bytes(),capture_output=True)
            assert result.returncode==0,result.stdout+result.stderr
            assert result.stdout==(ROOT/case["expected"]).read_bytes(),name
        print(name+": independent tool bytes OK")
    for label in ("empty","one"):
        data=(ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f21/tool-output"/("mscompress-"+label+".szdd")).read_bytes()
        if label=="empty":assert len(data)>14
        else:
            result=subprocess.run([str(TOOLS/"msexpand")],input=data,capture_output=True)
            assert result.stdout!=b"x"
        print("mscompress "+label+": original tool boundary isolated, excluded from valid fixtures")


if __name__=="__main__":main()
