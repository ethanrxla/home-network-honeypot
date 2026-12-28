"""Single-writer JSONL follower. No network enrichment or untrusted URL fetches."""
import collections
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import queue
import threading
import urllib.error
import urllib.request

DAY = 86400
HOOK = re.compile(r'(?i)(?:https?://)?(?:[\w-]+\.)*discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\S+')
LOGS = {"LAN": Path("/lan/opencanary.log"), "SSH": Path("/ssh/cowrie.json")}


def clean(value, limit=90):
    text = HOOK.sub("[redacted]", str(value))
    return " ".join(text.split()).replace("@", "＠").replace("`", "'")[:limit]


def post(url, message, opener=urllib.request.urlopen, sleep=time.sleep):
    body = json.dumps({"content": clean(message, 1900), "allowed_mentions": {"parse": []},
                       "flags": 4}).encode()
    for attempt in range(4):
        delay = 2 ** attempt
        try:
            request = urllib.request.Request(url, data=body, headers={
                "Content-Type": "application/json", "User-Agent": "HomeHoneypot/1.0"})
            with opener(request, timeout=8):
                return True
        except urllib.error.HTTPError as exc:
            with exc:
                if exc.code == 429:
                    try:
                        retry = exc.headers.get("Retry-After") or json.load(exc)["retry_after"]
                        delay = max(delay, float(retry))
                    except (KeyError, TypeError, ValueError):
                        pass
                elif exc.code < 500:
                    print("Discord rejected alert", exc.code)
                    return False
        except (OSError, ValueError):
            pass  # Exceptions may include the secret URL.
        if attempt < 3:
            sleep(delay)
    print("Discord delivery failed after retries")
    return False


def top(values):
    return ", ".join(f"{key} ({count})" for key, count in
                     collections.Counter(values).most_common(3)) or "-"


class Alerts:
    def __init__(self, state, emit, now):
        self.emit = emit
        self.sessions = state.setdefault("sessions", {})
        self.seen = state.setdefault("seen", {})
        self.counts = state.setdefault("counts", {})
        self.state = state
        state.setdefault("hour", int(now // 3600))

    def count(self, key):
        self.counts[key] = self.counts.get(key, 0) + 1

    def finish(self, key, now):
        s = self.sessions.pop(key)
        ip = s["ip"]
        if now - self.seen.get(ip, -DAY) < DAY:
            return
        self.seen[ip] = now
        self.emit(f"SSH {ip} client={s['client']} attempts={s['attempts']} "
                  f"users={top(s['users'])} passwords={top(s['passwords'])} "
                  f"commands={' | '.join(s['commands']) or '-'} "
                  f"files={' | '.join(s['files']) or '-'}")

    def tick(self, now):
        for key, session in list(self.sessions.items()):
            if now - session["last"] >= 300:
                self.finish(key, now)
        hour = int(now // 3600)
        if hour > self.state["hour"]:
            self.emit("Hourly digest " + " ".join(
                f"{k}={self.counts.get(k, 0)}" for k in
                ("sessions", "attempts", "commands", "files", "LAN")))
            self.counts.clear()
            self.state["hour"] = hour
            for ip in list(self.seen):
                if now - self.seen[ip] >= DAY:
                    del self.seen[ip]

    def line(self, kind, raw, now):
        try:
            e = json.loads(raw)
            if not isinstance(e, dict):
                return
            ip = str(ipaddress.ip_address(str(e.get("src_host" if kind == "LAN" else "src_ip", ""))))
            if kind == "LAN":
                port = int(e["dst_port"])
                code = int(e["logtype"])
                if 0 < port <= 65535 and not 1000 <= code <= 1006:
                    self.count("LAN")
                    self.emit(f"LAN {ip} port={port} logtype={code}")
                return
        except (ValueError, TypeError, OverflowError, KeyError, RecursionError):
            return
        event = e.get("eventid")
        if not isinstance(event, str) or not event.startswith("cowrie."):
            return
        key = ip + "/" + str(e.get("session", ""))[:80]
        if key not in self.sessions:
            self.count("sessions")
            self.sessions[key] = dict(ip=ip, client="-", attempts=0, users={},
                                      passwords={}, commands=[], files=[])
        s = self.sessions[key]
        s["last"] = now
        if event == "cowrie.client.version":
            s["client"] = clean(e.get("version", "-"))
        elif event in ("cowrie.login.success", "cowrie.login.failed"):
            self.count("attempts")
            if os.getenv("DRY_RUN") == "1" and re.fullmatch(r"check[0-9a-f]{12}", str(e.get("username"))):
                print("DRY_RUN login", e["username"])
            s["attempts"] += 1
            for field in ("username", "password"):
                if field in e:
                    values = s["passwords"] if field == "password" else s["users"]
                    value = clean(e[field], 48)
                    if len(values) < 256 or value in values:
                        values[value] = values.get(value, 0) + 1
        elif event == "cowrie.command.input":
            self.count("commands")
            if len(s["commands"]) < 6:
                s["commands"].append(clean(e.get("input", "")))
        elif event in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            self.count("files")
            if len(s["files"]) < 3:
                name = e.get("filename") or e.get("url") or e.get("outfile", "-")
                s["files"].append(f"{clean(name, 65)} SHA-256={clean(e.get('shasum', '-'), 64)}")
        elif event == "cowrie.session.closed":
            self.finish(key, now)


def follow(path, cursor, consume):
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        return
    with stream:
        info = os.fstat(stream.fileno())
        if cursor.get("inode") != info.st_ino or info.st_size < cursor["offset"]:
            cursor.update(inode=info.st_ino, offset=0, skipping=False)
        stream.seek(cursor["offset"])
        for _ in range(1000):
            line = stream.readline(262144)
            if not line.endswith(b"\n"):
                if len(line) < 262144:
                    break
                cursor["skipping"] = True
            else:
                if not cursor["skipping"]:
                    consume(line)
                cursor["skipping"] = False
            cursor["offset"] = stream.tell()


def main():
    dry = os.getenv("DRY_RUN", "1") == "1"
    url = os.getenv("DISCORD_WEBHOOK_URL", "")
    if not dry and not (url.startswith("https://discord.com/") and HOOK.fullmatch(url)):
        raise SystemExit("fill DISCORD_WEBHOOK_URL")
    checkpoint = Path("/state/alerts.json")
    state = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    # Keep reading both logs through retries. LAN jumps ahead of queued SSH.
    pending = queue.PriorityQueue(maxsize=2000)

    def deliver():
        while True:
            _, _, message = pending.get()
            post(url, message)

    if not dry:
        threading.Thread(target=deliver, daemon=True).start()

    def emit(message):
        if dry:
            print("DRY_RUN", clean(message, 1900))
        else:
            pending.put((not message.startswith("LAN "), time.monotonic(), message))

    alerts = Alerts(state, emit, time.time())
    previous = None
    while True:
        now = time.time()
        alerts.tick(now)
        for kind, path in LOGS.items():
            follow(path, state.setdefault(kind, {}), lambda raw: alerts.line(kind, raw, now))
        data = json.dumps(state)
        if data != previous:
            tmp = checkpoint.with_suffix(".tmp")
            tmp.write_text(data)
            tmp.replace(checkpoint)
            previous = data
        time.sleep(0.5)


if __name__ == "__main__":
    main()
