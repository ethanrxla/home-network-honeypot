"""Black-box tests and optional benchmark. Run from the repo with psutil installed."""
import os
from pathlib import Path
import re
import socket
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


def growth():
    """The old log grows between two polls and is then rotated. Nothing is lost."""
    with tempfile.TemporaryDirectory(dir=".") as tmp, open(Path(tmp) / "output", "wb", buffering=0) as out:
        base = Path(tmp)
        (base / "honeypot.toml").write_text(config)
        (base / "oui.txt").write_text("")
        log, seen = base / "cowrie.json", base / "output"
        log.write_bytes(record("seen") + record("cut")[:-1])
        child = subprocess.Popen([binary, "tail"], cwd=base, stdout=out)
        try:
            deadline = time.monotonic() + 15
            while b"cowrie.seen" not in seen.read_bytes():
                assert child.poll() is None and time.monotonic() < deadline
                time.sleep(.03)
            time.sleep(1)
            psutil.Process(child.pid).suspend()
            with log.open("ab") as f:
                f.write(b"\n" + record("late"))
            log.replace(base / "cowrie.json.2")
            log.write_bytes(record("after"))
            psutil.Process(child.pid).resume()
            while b"cowrie.after" not in seen.read_bytes():
                assert child.poll() is None and time.monotonic() < deadline
                time.sleep(.03)
        finally:
            child.kill()
            child.wait()
        names = re.findall(rb"cowrie\.(\w+)", seen.read_bytes())
        assert names == [b"seen", b"cut", b"late", b"after"], names
    print("PASS growth during rotation")


def relay():
    """The visitor's address reaches the honeypot, and one visitor cannot hold every slot."""
    backend = socket.create_server(("127.0.0.1", 0))
    backend.settimeout(10)
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    text = re.sub(r"(?m)^ssh = 0$", f"ssh = {port}", config)
    text = re.sub(r"(?m)^ssh_backend = 0$", f"ssh_backend = {backend.getsockname()[1]}", text)
    (root / "honeypot.toml").write_text(text)
    global proc
    proc = start("run")

    def visit():
        deadline = time.monotonic() + 10
        while True:
            try:
                c = socket.create_connection(("127.0.0.1", port), 5)
                break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(.1)
        c.settimeout(9)
        return c

    try:
        held = []
        for _ in range(8):
            c = visit()
            b = backend.accept()[0]
            assert b.recv(200).startswith(b"PROXY TCP4 127.0.0.1 127.0.0.1 "), "no PROXY header"
            held.append((c, b))
        with visit() as extra:
            try:
                assert extra.recv(1) == b"", "ninth session from one address was accepted"
            except ConnectionResetError:
                pass
        c, b = held.pop()
        b.close()
        assert c.recv(1) == b""
        time.sleep(6.5)  # the visitor never hangs up, but the slot comes back
        with visit():
            backend.accept()[0].close()
        print("PASS relay address, per-visitor limit, hang-up")
    finally:
        stop()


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
                # stop() kills the process, so an alert printed just before it can repeat.
                names = [n for i, n in enumerate(names) if i == 0 or n != names[i - 1]]
                assert names == [b"first", b"partial", b"retained", b"replacement", b"short"], names
                if os.name == "nt":
                    assert b"previously exited unexpectedly" in data
                print("PASS partial line, restart, retained rotation, truncation")
            finally:
                stop()
            growth()
            if os.name == "nt":
                relay()
