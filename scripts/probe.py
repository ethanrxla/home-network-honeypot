"""Publish listener health and PID 1 start time without a Docker socket."""
import os
from pathlib import Path
import runpy
import sys

if sys.argv[1] == "SSH":
    directory = Path("/cowrie/cowrie-git/var/log/cowrie")
    healthy = any(r.split()[1].endswith(":08AE") and r.split()[3] == "0A"
                  for r in Path("/proc/net/tcp").read_text().splitlines()[1:])
else:
    directory = Path("/logs")
    sys.argv = ["/run.py", "--health"]
    try:
        runpy.run_path("/run.py", run_name="__main__")
    except SystemExit as result:
        healthy = result.code == 0

start = Path("/proc/1/stat").read_text().rsplit(")", 1)[1].split()[19]
tmp = directory / ".health.tmp"
tmp.write_text(f"{start} {int(healthy)}")
os.replace(tmp, directory / ".health")
sys.exit(0 if healthy else 1)
