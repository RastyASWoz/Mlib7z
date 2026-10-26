"""Independent validation of Windows-produced writer-check artifacts."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[4];STAGE=ROOT/"docs/archive/historical-backups/2026-10-23-f16";TOOLS=STAGE/"tools/root";FOLDER=STAGE/"writer-check"
ENV=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"),RPM_CONFIGDIR=str(TOOLS/"usr/lib/rpm"))
CPIO=TOOLS/"usr/bin/cpio"
if not CPIO.exists():CPIO=TOOLS/"bin/cpio"
expected=json.loads((FOLDER/"expected.json").read_text(encoding="utf-8"));log=[]
def command(*args,input=None,cwd=None):
    result=subprocess.run(list(map(str,args)),env=ENV,input=input,cwd=cwd,capture_output=True,timeout=30)
    if result.returncode:raise RuntimeError(str(args)+"\n"+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
    return result.stdout
def tree(folder):return {p.relative_to(folder).as_posix():{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in folder.rglob("*") if p.is_file()}
for fmt in ("ar","cpio","rpm"):
    path=FOLDER/("created."+fmt)
    with tempfile.TemporaryDirectory() as temporary:
        output=Path(temporary)
        if fmt=="ar":command("ar","x",path,cwd=output)
        else:
            if fmt=="rpm":
                result=command(TOOLS/"usr/bin/rpmkeys","--checksig","--verbose",path);log.append(result.decode())
                query=command(TOOLS/"usr/bin/rpm","-qp","--qf","%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n",path);log.append(query.decode())
                dump=command(TOOLS/"usr/bin/rpm","-qp","--dump",path).decode().splitlines()
                for line in dump:
                    fields=line.split();name=fields[0].lstrip("/")
                    if name in expected[fmt]:assert int(fields[1])==expected[fmt][name]["bytes"] and fields[3]==expected[fmt][name]["sha256"]
                data=command(TOOLS/"usr/bin/rpm2cpio",path)
            else:data=path.read_bytes()
            command(CPIO,"-idm","--quiet",input=data,cwd=output)
        if tree(output)!=expected[fmt]:
            actual=tree(output);raise RuntimeError("independent extraction mismatch: "+fmt+" missing="+str(expected[fmt].keys()-actual.keys())+" extra="+str(actual.keys()-expected[fmt].keys()))
        log.append("PASS: independent "+fmt+" file names / bytes / SHA-256")
(ROOT/"docs/archive/validation-reports/2026-10-23-f16/writer-independent.log").write_text("\n".join(log)+"\n",encoding="utf-8")
print("\n".join(log))
