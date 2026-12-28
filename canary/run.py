"""Start only the OpenCanary modules with available host bindings."""
import json
import os
import sys
from importlib.resources import files
from pathlib import Path

config = json.loads(files("opencanary").joinpath("data/settings.json").read_text())
services = os.environ["SERVICES"].split()
for key in config:
    if key.endswith(".enabled"):
        config[key] = key.removesuffix(".enabled") in services

config.update({
    "vnc.port": 5900,
    "ftp.log_auth_attempt_initiated": True,
    "telnet.log_tcp_connection": True,
    "http.log_redirect_request": True,
    "mysql.log_connection_made": True,
    # A port canary, never a real file share or Samba audit reader.
    "smb.enabled": False,
    "tcpbanner.enabled": "smb" in services,
    "tcpbanner_1.enabled": "smb" in services,
    "tcpbanner_1.port": 445,
})
config["logger"]["kwargs"]["handlers"] = {
    "file": {"class": "logging.handlers.RotatingFileHandler",
             "filename": "/logs/opencanary.log", "maxBytes": 10485760, "backupCount": 5}
}
if "--health" in sys.argv:
    # Check kernel listeners without generating synthetic canary hits.
    ports = {int(row.split()[1].split(":")[1], 16)
             for row in Path("/proc/net/tcp").read_text().splitlines()[1:]
             if row.split()[3] == "0A"}
    expected = {config[("tcpbanner_1" if name == "smb" else name) + ".port"]
                for name in services}
    sys.exit(0 if expected and expected <= ports else 1)

Path("opencanary.conf").write_text(json.dumps(config))
os.execlp("twistd", "twistd", "-noy", "/usr/local/bin/opencanary.tac", "--pidfile=")
