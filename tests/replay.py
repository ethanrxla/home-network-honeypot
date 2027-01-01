"""Synthetic Cowrie sessions only. No network or webhook credentials needed."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time

binary = Path("hnh.exe" if os.name == "nt" else "hnh").resolve()
config = re.sub(r"(?m)^(\w+) = \d+$", r"\1 = 0", Path("honeypot.toml").read_text())
config = config.replace("data/cowrie/log/cowrie", ".").replace("data/cowrie/lib/cowrie/tty", "captures")


def frame(t, body, op=3):
    return struct.pack("<6I", op, 0, len(body), 2, 1704067200, t) + body


def event(session, kind="log.closed", t=0, **fields):
    if kind == "log.closed":
        fields.setdefault("ttylog", session + ".tty")
    return json.dumps(dict(session=session, eventid="cowrie." + kind, src_ip="192.0.2.1",
                           timestamp=f"2024-01-01T00:00:00.{t:06}Z", **fields)) + "\n"


def run(lines, marker):
    with log.open("a") as f:
        f.write(lines)
    with output.open("wb") as f:
        proc = subprocess.Popen([binary, "run", "--dry-run"], cwd=root, stdout=f)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert proc.poll() is None, proc.returncode
                data = output.read_bytes().replace(b"\r\n", b"\n")
                if marker in data:
                    time.sleep(.2)
                    return data
                time.sleep(.05)
            raise AssertionError(data[-500:])
        finally:
            proc.kill()
            proc.wait()


with tempfile.TemporaryDirectory(dir=".") as tmp:
    root = Path(tmp)
    log, output = root / "cowrie.json", root / "stdout"
    (root / "honeypot.toml").write_text(config)
    (root / "oui.txt").write_text("")
    tty = root / "captures"
    tty.mkdir()
    (tty / "direct.tty").write_bytes(frame(2, b"one\n") + frame(4, b"two\n"))
    (tty / "term.tty").write_bytes(frame(0, b"", 1) + frame(1, b"user$ ") +
        frame(2, b"id\r\n") + frame(4, b"uid=1000\r\nuser$ ") +
        frame(5, b"id\r\n") + frame(7, b"uid=1000\r\n") + frame(8, b"", 2))
    (tty / "bad.tty").write_bytes(frame(1, b"partial!")[:-1])
    (root / "outside.tty").write_bytes(frame(1, b"must not appear"))
    (tty / "unsafe.tty").write_bytes(frame(1, b"@everyone \x60\x60\x60\nSTATUS forged\x00/api/webhooks/example\xff\xe2\x80\xae"))
    (tty / "long.tty").write_bytes(frame(1, b"x" * 8_000_000 + b"LAST BYTE"))
    run(event("direct", "command.input", 1, input="first") +
        event("term", "command.input", 3, input="id"), b"input=id")
    data = run(event("direct", "command.input", 3, input="second") +
               event("term", "command.input", 6, input="id") +
               event("direct") + event("term") + event("absent") + event("bad") +
               event("escape", ttylog="../outside.tty") + event("unsafe") +
               event("long") + event("after", "future"), b"cowrie.future")
    assert b"$ first\n| one\n| $ second\n| two" in data, data[:1300]
    assert data.count(b"user$ id\n| uid=1000") == 2 and b"| $ id" not in data
    assert data.count(b"[recording unavailable]") == 2 and b"must not appear" not in data
    assert b"partial" in data and b"[incomplete recording body]" in data
    assert b"@everyone \\x60\\x60\\x60\n| STATUS forged\\x00/api/webhooks/example\\xff\\xe2\\x80\\xae" in data
    assert data.count(b"DRY_RUN attachment") == 2 and data.count(b"LAST BYTE") == 1
    assert sum(map(len, re.findall(b"x{100,}", data))) == 8_000_000
    print("PASS direct, restart, PTY, missing, truncated, traversal, formatting, multipart, later alerts")
