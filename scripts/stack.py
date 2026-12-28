"""Shared host-side launch and loopback verification for PowerShell and Bash."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
OVERRIDE = ROOT / ".honeypot.json"
WINDOWS = os.name == "nt"
PORTS = dict(ftp=21, telnet=23, http=80, mysql=3306, redis=6379, vnc=5900,
             rdp=3389, smb=445)
COMPOSE = ["docker", "compose", "-f", "docker-compose.yml", "-f", OVERRIDE.name]


def output(*args):
    return subprocess.run(args, capture_output=True, text=True).stdout.strip()


def owner(port):
    if WINDOWS:
        return output("powershell.exe", "-NoProfile", "-Command",
                      f"Get-NetTCPConnection -State Listen -LocalPort {port} | "
                      "ForEach-Object { Get-Process -Id $_.OwningProcess } | "
                      "Select-Object Id,ProcessName | Out-String")
    if shutil.which("ss"):
        return output("ss", "-ltnp", f"sport = :{port}")
    if shutil.which("lsof"):
        return output("lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN")
    return ""


def select(env):
    ip = str(ipaddress.IPv4Address(env.get("LAN_BIND_IP", "0.0.0.0")))
    selected = {}
    used = set()
    for name, target in {"ssh": 2222, **PORTS}.items():
        if name == "smb" and not sys.platform.startswith("linux"):
            continue
        key = "SSH_PUBLIC_PORT" if name == "ssh" else name.upper() + "_PORT"
        port = int(env.get(key, 0 if name == "rdp" and sys.platform == "win32" else target))
        bind = str(ipaddress.IPv4Address(env.get("SSH_BIND_IP", "0.0.0.0"))) if name == "ssh" else ip
        if not port:
            continue
        if not 1 <= port <= 65535 or (port == 22 and name != "ssh"):
            raise SystemExit(f"Invalid or reserved {key}")
        if port in used:
            print(f"Skipping {name}: {port} already selected by another listener")
            continue
        try:
            with socket.socket() as listener:
                if WINDOWS:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                listener.bind((bind, port))
        except PermissionError as exc:
            # Rootful Docker can publish low ports for an unprivileged Linux user.
            if WINDOWS or port >= 1024 or output("ss", "-H", "-ltn", f"sport = :{port}"):
                print(f"Skipping {name} {port}: {exc}", owner(port))
                continue
        except OSError as exc:
            print(f"Skipping {name} {port}: {exc}", owner(port) or "owner unavailable")
            continue
        used.add(port)
        selected[name] = f"{bind}:{port}:{target}"
    return selected


def override(selected):
    lan = {k: v for k, v in selected.items() if k != "ssh"}
    services = {"cowrie": {}, "canary": {}}
    if "ssh" in selected:
        services["cowrie"]["ports"] = [selected["ssh"]]
    else:
        services["cowrie"]["profiles"] = ["skipped"]
    if lan:
        services["canary"].update(ports=list(lan.values()), environment={"SERVICES": " ".join(lan)})
    else:
        services["canary"]["profiles"] = ["skipped"]
    sensors = (["SSH"] if "ssh" in selected else []) + (["LAN"] if lan else [])
    services["alerter"] = {"environment": {"SENSORS": " ".join(sensors)}}
    return {"services": services}


def start(env):
    if OVERRIDE.exists() and output(*COMPOSE, "ps", "-q"):
        print("Stack already running. Stop before changing bindings.")
        subprocess.run(COMPOSE + ["ps"], check=True)
        return
    selected = select(env)
    if not selected:
        raise SystemExit("No listeners available")
    data = Path(env.get("DATA_DIR") or "./data").expanduser().resolve()
    if ROOT in data.parents and data != ROOT / "data":
        raise SystemExit("Use ./data or a private directory outside the repository")
    if data == ROOT:
        raise SystemExit("DATA_DIR must be a dedicated directory")
    os.environ["DATA_DIR"] = str(data).replace("\\", "/")
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    directories = ["cowrie/lib/cowrie", "cowrie/log/cowrie", "cowrie/lib/cowrie/tty",
                   "cowrie/lib/cowrie/downloads", "cowrie/run", "canary", "state"]
    for directory in directories:
        (data / directory).mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("linux"):
        # Bind only these dedicated folders. Never recursively chown a host path.
        mounts = [arg for i, d in enumerate(directories)
                  for arg in ("-v", f"{data / d}:/volume{i}")]
        subprocess.run(["docker", "run", "--rm", "--network=none", *mounts,
                        "alpine:3.21", "chown", "999:999",
                        *(f"/volume{i}" for i in range(len(directories)))], check=True)
    OVERRIDE.write_text(json.dumps(override(selected)))
    os.environ["COMPOSE_PARALLEL_LIMIT"] = "1"
    services = subprocess.check_output(COMPOSE + ["config", "--services"], text=True)
    for service in services.splitlines():
        subprocess.run(COMPOSE + ["build", service], check=True)
    try:
        subprocess.run(COMPOSE + ["up", "-d", "--no-build", "--wait", "--wait-timeout", "90"],
                       check=True)
    finally:
        subprocess.run(COMPOSE + ["ps", "-a"], check=True)
    if WINDOWS:
        print("Optional always-on settings (review before running):")
        print("powercfg /change standby-timeout-ac 0")
        print("powercfg /change hibernate-timeout-ac 0")
        print("Review only. Run approved rules in elevated PowerShell:")
        for name, binding in selected.items():
            ip, port, _ = binding.split(":")
            scope = "" if name == "ssh" else " -RemoteAddress LocalSubnet"
            if ip != "0.0.0.0":
                scope += f" -LocalAddress {ip}"
            print(f"New-NetFirewallRule -DisplayName 'Honeypot {name}' -Profile Private "
                  f"-Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow{scope}")


def hit(name, host, port):
    with socket.create_connection((host, port), timeout=5) as sock:
        if name == "vnc":
            with sock.makefile("rb") as stream:
                if not stream.readline(32).startswith(b"RFB "):
                    raise RuntimeError("Unexpected VNC banner")
                sock.sendall(b"RFB 003.003\n")
                if len(stream.read(20)) != 20:
                    raise RuntimeError("Missing VNC challenge")
                sock.sendall(bytes(16))
        else:
            payload = {"ftp": b"USER selftest\r\nPASS junk\r\n",
                       "http": b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
                       "redis": b"*1\r\n$4\r\nPING\r\n",
                       "rdp": b"Cookie: mstshash=selftest\r\n"}.get(name)
            if payload:
                sock.sendall(payload)
        time.sleep(0.2)


def selftest():
    import paramiko
    config = json.loads(OVERRIDE.read_text())["services"]
    if output(*COMPOSE, "exec", "-T", "alerter", "printenv", "DRY_RUN") != "1":
        raise SystemExit("Start with DRY_RUN=1 first")
    if not config["cowrie"].get("ports"):
        raise SystemExit("Cowrie skipped. Free the SSH port and restart.")
    # Only exercise currently published ports of this Compose project.
    def local(service, binding):
        ip, port, target = binding.split(":")
        if output(*COMPOSE, "port", "--protocol", "tcp", service, target) != f"{ip}:{port}":
            raise SystemExit(f"Missing live binding for {service} {target}")
        host = "127.0.0.1" if ip == "0.0.0.0" else ip
        with socket.socket() as check:
            check.bind((host, 0))
        return host, int(port)

    since = str(int(time.time()))
    marker = "check" + uuid.uuid4().hex[:12]
    host, port = local("cowrie", config["cowrie"]["ports"][0])
    with socket.create_connection((host, port), timeout=8) as sock, paramiko.SSHClient() as client:
        source = sock.getsockname()[0]
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(host, port, sock=sock, username=marker, password="junk-selftest",
                       allow_agent=False, look_for_keys=False, timeout=8, auth_timeout=10)
        client.exec_command("whoami", timeout=5)[1].read()
    expected = []
    canary = config["canary"]
    for name, binding in zip(canary.get("environment", {}).get("SERVICES", "").split(),
                             canary.get("ports", [])):
        hit(name, *local("canary", binding))
        expected.append(f" port={PORTS[name]} ")
    for _ in range(30):
        logs = output(*COMPOSE, "logs", "--since", since, "alerter")
        missing = [s for s in expected if s not in logs]
        peer = re.search(rf"DRY_RUN SSH (\S+) cowrie\.login\.success .*username={marker}\b", logs)
        if not peer:
            missing.append("marked SSH login")
        if not missing:
            print(f"SSH client={source} Cowrie peer={peer[1]}")
            if peer[1] != source:
                print("WARNING: source IP rewritten. Verify from a second LAN device before forwarding.")
            print("PASS: alerter saw SSH login and all published canaries", expected)
            return
        time.sleep(1)
    raise SystemExit(f"Missing dry-run events: {missing}")


def main(action):
    os.chdir(ROOT)
    if not shutil.which("docker") or subprocess.run(
            ["docker", "info"], stdout=subprocess.DEVNULL).returncode:
        raise SystemExit("Start Docker first")
    if action == "stop":
        args = COMPOSE if OVERRIDE.exists() else COMPOSE[:4]
        subprocess.run(args + ["--profile", "*", "down"], check=True)
        return
    if not Path(".env").exists():
        shutil.copyfile(".env.example", ".env")
        raise SystemExit("Created .env: fill DISCORD_WEBHOOK_URL or keep DRY_RUN=1 and rerun")
    env = {}
    for line in Path(".env").read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    if env.get("DRY_RUN", "1") not in ("0", "1"):
        raise SystemExit("Set DRY_RUN to 0 or 1")
    if env.get("DRY_RUN") == "0" and not env.get("DISCORD_WEBHOOK_URL"):
        raise SystemExit("fill DISCORD_WEBHOOK_URL")
    os.environ.update({key: env.get(key, default) for key, default in
                       {"DRY_RUN": "1", "DISCORD_WEBHOOK_URL": "", "DATA_DIR": "./data"}.items()})
    for kind in ("SSH", "LAN", "MALWARE", "STATUS"):
        key = "DISCORD_WEBHOOK_" + kind
        os.environ[key] = env.get(key, "")
    if action == "start":
        start(env)
    elif action == "selftest":
        selftest()


if __name__ == "__main__":
    main(sys.argv[1])
