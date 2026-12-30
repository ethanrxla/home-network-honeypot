"""Transactional JSONL follower and at-least-once Discord outbox."""
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import sqlite3
import time
import urllib.error
import urllib.request

HOOK = re.compile(r'(?i)(?:https?://)?(?:[\w-]+\.)*discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\S+')
LOGS = {"LAN": Path("/lan/opencanary.log"), "SSH": Path("/ssh/cowrie.json")}
ROUTES = ("SSH", "LAN", "MALWARE", "STATUS")


def clean(value, limit=300):
    text = HOOK.sub("[redacted]", str(value)).encode("utf-8", "replace").decode()
    return " ".join(text.split()).replace("@", "＠").replace("`", "'")[:limit]


def routes(env):
    default = env.get("DISCORD_WEBHOOK_URL")
    return {kind: env.get("DISCORD_WEBHOOK_" + kind) or default for kind in ROUTES}


def event(kind, raw):
    try:
        e = json.loads(raw)
        if not isinstance(e, dict):
            return
        if kind == "LAN":
            ip = ipaddress.ip_address(str(e["src_host"]))
            port, code = int(e["dst_port"]), int(e["logtype"])
            if 0 < port <= 65535 and not 1000 <= code <= 1006:
                return kind, f"LAN {ip} port={port} logtype={code} {clean(e.get('logdata', ''))}"
            return
        name = e["eventid"]
        if not isinstance(name, str) or not name.startswith("cowrie."):
            return
        ip = ipaddress.ip_address(str(e["src_ip"])) if e.get("src_ip") else "unknown"
        if "file_download" in name or "file_upload" in name:
            kind = "MALWARE"
        fields = ("timestamp", "session", "username", "password", "version", "shasum", "url",
                  "filename", "outfile", "input", "duration", "message")
        details = " ".join(f"{'SHA-256' if key == 'shasum' else key}={clean(e[key])}"
                           for key in fields if key in e)
        return kind, f"{kind} {ip} {clean(name)} {details}"
    except (ValueError, TypeError, OverflowError, KeyError, RecursionError):
        return


def post(url, message, opener=urllib.request.urlopen):
    """Return None for success, otherwise the minimum seconds before retry."""
    body = json.dumps({"content": message, "allowed_mentions": {"parse": []},
                       "flags": 4}).encode()
    try:
        request = urllib.request.Request(url, data=body, headers={
            "Content-Type": "application/json", "User-Agent": "HomeHoneypot/2.0"})
        with opener(request, timeout=8):
            return None
    except urllib.error.HTTPError as exc:
        with exc:
            print("Discord rejected alert", exc.code)
            if exc.code == 429:
                delays = [1]
                try:
                    delays.append(float(exc.headers.get("Retry-After", 0)))
                except (TypeError, ValueError):
                    pass
                try:
                    delays.append(float(json.load(exc)["retry_after"]))
                except (KeyError, TypeError, ValueError, OSError, http.client.HTTPException):
                    pass
                return max(d for d in delays if math.isfinite(d))
    except (OSError, ValueError, http.client.HTTPException):
        print("Discord delivery failed")  # Never print exceptions containing URLs.
    return 0


class Outbox:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS pending (
                id INTEGER PRIMARY KEY, kind TEXT, message TEXT,
                due REAL DEFAULT 0, failures INTEGER DEFAULT 0);
            CREATE INDEX IF NOT EXISTS by_kind ON pending(kind, id);
            CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, data TEXT);
        """)

    def load(self, legacy):
        row = self.db.execute("SELECT data FROM checkpoint").fetchone()
        if row:
            return json.loads(row[0])
        if legacy.exists():
            old = json.loads(legacy.read_text())
            return {k: old[k] for k in LOGS if k in old}
        return {}

    def save(self, state):
        self.db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?)", (json.dumps(state),))

    def enqueue(self, kind, message):
        self.db.execute("INSERT INTO pending(kind,message) VALUES (?,?)",
                        (kind, clean(message, 1900)))

    def drain(self, urls, send=post, clock=time.time):
        # Only the oldest row per resolved webhook is eligible, including fallback.
        heads = []
        for kind in ROUTES:
            row = self.db.execute("SELECT id,kind,message,due,failures FROM pending "
                                  "WHERE kind=? ORDER BY id LIMIT 1", (kind,)).fetchone()
            if row:
                heads.append(row)
        seen = set()
        # A dedicated status channel can report a flood while other routes drain.
        eligible = []
        for key, kind, message, due, failures in sorted(heads):
            url = urls[kind]
            if url in seen:
                continue
            seen.add(url)
            if due > clock():
                continue
            eligible.append((kind != "STATUS", key, url, message, failures))
        if eligible:
            _, key, url, message, failures = min(eligible)
            delay = send(url, message)
            with self.db:
                if delay is None:
                    self.db.execute("DELETE FROM pending WHERE id=?", (key,))
                else:
                    due = clock() + max(delay, 2 ** min(failures, 8))
                    self.db.execute("UPDATE pending SET due=?, failures=failures+1 WHERE id=?",
                                    (due, key))
            return True
        return False


def follow(path, cursor, consume):
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        return
    with stream:
        info = os.fstat(stream.fileno())
        # Finish retained rotated files before advancing to the new inode.
        if cursor.get("inode") and cursor["inode"] != info.st_ino:
            rotated = []
            for other in path.parent.glob(path.name + ".*"):
                try:
                    stat = other.stat()
                except FileNotFoundError:
                    continue
                if other.is_file() and not other.is_symlink() and other.suffix != ".gz":
                    rotated.append((stat.st_mtime_ns, stat.st_ino, other))
            found = False
            for _, inode, other in sorted(rotated):
                if inode == cursor["inode"]:
                    found = True
                if found:
                    with other.open("rb") as old:
                        old.seek(cursor["offset"] if inode == cursor["inode"] else 0)
                        for line in old:
                            if line.endswith(b"\n"):
                                consume(line)
        if cursor.get("inode") != info.st_ino or info.st_size < cursor["offset"]:
            cursor.update(inode=info.st_ino, offset=0)
        stream.seek(cursor["offset"])
        for _ in range(1000):
            line = stream.readline()
            if not line.endswith(b"\n"):
                break
            consume(line)
            cursor["offset"] = stream.tell()


def monitor(state, logs, now, count, emit):
    def status(text):
        emit("STATUS", "STATUS " + text)

    if now >= state.setdefault("heartbeat", now + 21600):
        status(f"heartbeat pending={count}")
        state["heartbeat"] = now + 21600
    if count >= 30 and now >= state.get("report", 0):
        status(f"backlog pending={count}")
        state["report"] = now + 600
    elif count < 30:
        state.pop("report", None)
    for kind, path in logs.items():
        sensor = state.setdefault(kind, {})
        if now - sensor.setdefault("last", now) >= 600:
            if not sensor.get("quiet"):
                status(f"{kind} no logs for 10 minutes")
                sensor["quiet"] = True
        elif sensor.pop("quiet", False):
            status(f"{kind} logging resumed")
        try:
            probe = path.with_name(".health")
            boot, healthy = probe.read_text().split()
            if sensor.setdefault("boot", boot) != boot:
                status(f"{kind} container restarted (possible crash)")
                sensor["boot"] = boot
            ok = healthy == "1" and now - probe.stat().st_mtime < 60
        except (OSError, ValueError):
            ok = now - sensor.setdefault("waiting", now) < 60
        if sensor.get("ok", True) != ok:
            status(f"{kind} " + ("healthy again" if ok else "unhealthy or stopped"))
        sensor["ok"] = ok


def main(directory=Path("/state"), send=post):
    dry = os.getenv("DRY_RUN", "1") == "1"
    urls = routes(os.environ)
    if not dry and any(not u or not u.startswith("https://discord.com/") or
                       not HOOK.fullmatch(u) for u in urls.values()):
        raise SystemExit("Check Discord webhook settings")
    box = Outbox(directory / "alerts.sqlite3")
    state = box.load(directory / "alerts.json")
    logs = {k: LOGS[k] for k in os.getenv("SENSORS", "SSH LAN").split()}
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def emit(kind, message):
        if dry:
            print("DRY_RUN", clean(message, 1900))
        else:
            box.enqueue(kind, message)

    def consume(kind, raw):
        state[kind]["last"] = now
        alert = event(kind, raw)
        if alert:
            emit(*alert)

    with box.db:
        if state.get("running"):
            emit("STATUS", "STATUS alerter previously exited unexpectedly")
        emit("STATUS", "STATUS started sensors=" + ",".join(logs))
        state["running"] = True
        box.save(state)
    previous = None
    while not stopping:
        now = time.time()
        with box.db:
            for kind, path in logs.items():
                follow(path, state.setdefault(kind, {}), lambda raw: consume(kind, raw))
            count = box.db.execute("SELECT count(*) FROM pending").fetchone()[0]
            monitor(state, logs, now, count, emit)
            snapshot = json.dumps(state)
            if snapshot != previous:
                box.save(state)
                previous = snapshot
        (directory / "alive").touch()
        if dry or not box.drain(urls, send):
            time.sleep(0.5)
    with box.db:
        emit("STATUS", "STATUS stopping")
        state["running"] = False
        box.save(state)
    if not dry:
        # Leave unsent rows durable when the grace period is nearly exhausted.
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline and box.drain(urls, send):
            pass
    box.db.close()


if __name__ == "__main__":
    main()
