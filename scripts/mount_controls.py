"""Exercise real Docker mount and capability controls with one disposable private volume.

This script checks the fixture layer independently. It never calls the inspector.
"""

import json
import subprocess
import uuid

IMAGE = "python:3.12.10-slim-bookworm"
SETUP = """
import os
for file,mode in [('private',0),('writable',0o666)]:
    fd=os.open('/scratch/'+file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    os.fchmod(fd,mode)
    os.close(fd)
"""
CHECK = """
import errno,json,os,sys
credentials=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
mode=int(credentials['CapEff'],16)
path='/data/'+sys.argv[1]
try:
    fd=os.open(path,{'read':os.O_RDONLY,'write':os.O_WRONLY,'create':os.O_WRONLY|os.O_CREAT|os.O_EXCL}[sys.argv[2]],0o600)
    os.close(fd)
except OSError as exc:
    result=errno.errorcode[exc.errno]
else:
    result='OK'
print(json.dumps([mode,result]))
"""


def docker(*args):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=20
    ).stdout.strip()


def main():
    name = "bindwhy-check-" + uuid.uuid4().hex
    if docker("volume", "create", name) != name:
        raise RuntimeError("Volume creation failed")
    try:
        source = docker("volume", "inspect", "--format", "{{.Mountpoint}}", name)
        if source != "/var/lib/docker/volumes/" + name + "/_data":
            raise SystemExit("Unsupported volume location")
        base = ["run", "--rm", "--network", "none", "--cap-drop", "ALL"]
        docker(
            *base,
            "--mount",
            f"type=volume,source={name},destination=/scratch",
            IMAGE,
            "python",
            "-c",
            SETUP,
        )
        for case, item, op, cap, ro, expected in [
            ("F04-drop", "private", "read", 0, False, "EACCES"),
            ("F04-control", "private", "read", 2, False, "OK"),
            ("F06-read", "writable", "read", 0, True, "OK"),
            ("F06-write", "writable", "write", 0, True, "EROFS"),
            ("F06-create", "new", "create", 0, True, "EROFS"),
        ]:
            mount = f"type=bind,source={source},destination=/data" + (
                ",readonly" if ro else ""
            )
            options = ["--cap-add", "DAC_OVERRIDE"] if cap else []
            observed = json.loads(
                docker(
                    *base,
                    *options,
                    "--mount",
                    mount,
                    IMAGE,
                    "python",
                    "-c",
                    CHECK,
                    item,
                    op,
                )
            )
            print(case, "CapEff", observed[0], observed[1])
            assert observed == [cap, expected]
    finally:
        docker("volume", "rm", name)


if __name__ == "__main__":
    main()
