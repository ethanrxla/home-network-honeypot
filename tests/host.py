"""Black-box tests and optional benchmark. Run from the repo with psutil installed."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import psutil

binary = Path("hnh.exe" if os.name == "nt" else "hnh").resolve()
config = re.sub(r"(?m)^(\w+) = \d+$", r"\1 = 0", Path("honeypot.toml").read_text())
config = config.replace("data/cowrie/log/cowrie", ".")


def record(name):
    return ('{"eventid":"cowrie.' + name + '","src_ip":"10.0.0.2"}\n').encode()


def start(cmd):
    return subprocess.Popen([binary, cmd, "--dry-run"], cwd=root, stdout=output,
                            env={**os.environ, "DRY_RUN": "1"})


def wait_for(marker, count=1, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert proc.poll() is None, proc.returncode
        data = capture.read_bytes()
        if data.count(marker) >= count:
            return data
        time.sleep(.03)
    raise AssertionError(f"missing {marker!r}")


def stop():
    proc.terminate()
    proc.wait(timeout=10)


with tempfile.TemporaryDirectory(dir=".") as tmp:
    root = Path(tmp)
    (root / "honeypot.toml").write_text(config)
    (root / "oui.txt").write_text("")
    log = root / "cowrie.json"
    capture = root / "output"
    with capture.open("wb", buffering=0) as output:
        if "--bench" in sys.argv:
            n = 10000
            log.write_bytes(record("session.connect") * n)
            t = time.perf_counter()
            proc = start("tail")
            try:
                wait_for(b"cowrie.session.connect", n, 120)
                seconds = time.perf_counter() - t
                rss = psutil.Process(proc.pid).memory_info().rss
                print(f"{n} records in {seconds:.3f}s, {n/seconds:.0f}/s, ending RSS {rss/1048576:.1f} MiB")
            finally:
                stop()
        else:
            log.write_bytes(record("first") + record("partial")[:-1])
            proc = start("run")
            try:
                assert b"cowrie.partial" not in wait_for(b"cowrie.first")
                with log.open("ab") as f:
                    f.write(b"\n")
                wait_for(b"cowrie.partial")
            finally:
                stop()
            with log.open("ab") as f:
                f.write(record("retained"))
            log.rename(root / "cowrie.json.1")
            log.write_bytes(record("replacement"))
            proc = start("run")
            try:
                wait_for(b"cowrie.replacement")
                log.write_bytes(record("short"))
                data = wait_for(b"cowrie.short")
                names = re.findall(rb"cowrie\.(\w+)", data)
                assert names == [b"first", b"partial", b"retained", b"replacement", b"short"], names
                if os.name == "nt":
                    assert b"previously exited unexpectedly" in data
                print("PASS partial line, restart, retained rotation, truncation")
            finally:
                stop()
