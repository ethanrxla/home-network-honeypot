# Home network honeypot

Cowrie is the only Compose service. Its existing image overlay, observation guard and Python sensor agent stay in `cowrie/`. Run the Blood executable `hnh` on the host, from this directory. It follows Cowrie JSONL, accepts and closes TCP connections on unused ports and reads the local IPv4 neighbor table. No client payloads are read by the LAN listeners. The service names describe the ports. They do not implement login pages or protocol emulators.

Start on loopback. Use only equipment and networks you administer. Never forward the LAN ports, change the real SSH service to make room, fetch reported URLs or run captured files. Keep Docker and this host isolated and patched. Treat logs, state, terminal output and Discord channels as sensitive. Restrict access to the service account.

## Windows x64

Install Docker Desktop with Linux containers, Blood 0.0.26, Clang 16+ with lld-link, MSVC Build Tools and a Windows SDK with WinSQLite3. In PowerShell from a fresh checkout:

```powershell
$env:BLOOD_CC = 'D:\LLVM\bin\clang.exe'
Copy-Item .env.example .env -ErrorAction Stop
blood check
blood lint
blood test
blood build -o hnh.exe
.\hnh.exe selftest --dry-run
.\hnh.exe check-ports
'lib/cowrie/tty','lib/cowrie/downloads','log/cowrie','run' | ForEach-Object {
    New-Item -ItemType Directory -Force "data/cowrie/$_" | Out-Null
}
docker compose up -d --build cowrie
docker compose ps
.\scripts\run.ps1
```

The wrapper reads only plain, unquoted DRY_RUN and DISCORD_WEBHOOK_* entries from .env. A direct invocation reads process environment variables. Ctrl+C stops the foreground process. After verification, run `scripts/install-task.ps1` once as the intended user. It starts now and at that user's logon, restarts failed runs after one minute and has no runtime limit. It requires a signed-in session and running Docker Desktop. Use `scripts/uninstall-task.ps1` to remove the task. Keep the host awake. No script changes sshd or firewall rules.

## Pop!_OS / Linux x64

Install Docker Engine with Compose and Blood 0.0.26. From a fresh checkout in /opt/hnh:

```sh
sudo apt install clang build-essential libsqlite3-dev libcurl4-openssl-dev iproute2
export BLOOD_CC=clang
blood check && blood lint && blood test && blood build -o hnh
./hnh selftest --dry-run
./hnh check-ports
umask 077
cp -n .env.example .env
sudo useradd --system --no-create-home --shell /usr/sbin/nologin hnh
sudo install -d -m 700 -o hnh -g hnh state
sudo install -d -m 755 -o 999 -g 999 data/cowrie/lib/cowrie data/cowrie/lib/cowrie/tty data/cowrie/lib/cowrie/downloads data/cowrie/log/cowrie data/cowrie/run
docker compose up -d --build cowrie
docker compose ps
```

Use an existing dedicated user if already present. Set `database = "state/hnh.sqlite3"` in honeypot.toml for the unit. Ensure hnh can traverse the checkout, read oui.txt, the config, Cowrie log directory and .health, and write only its state directory. Keep .env private to the operator and systemd. The unit grants low-port binding. Unprivileged foreground checks may report those ports unavailable. Install after reviewing paths:

```sh
sudo install -m 644 scripts/hnh.service /etc/systemd/system/hnh.service
sudo systemctl daemon-reload
sudo systemctl enable --now hnh
sudo journalctl -u hnh -f
```

Use `sudo systemctl disable --now hnh` to stop automatic startup. Stop Cowrie with `docker compose down`. On migration, drain the old alerter first and remove the old Compose services with the old project configuration. Keep the shared data private. hnh starts a new database and replays the current log from byte zero. It does not import the old queue or cursor.

## Configuration and validation

* Cowrie publishes loopback TCP 2222 by default. Set SSH_BIND_IP and SSH_PUBLIC_PORT in .env for another available endpoint. A conflict blocks Compose startup. Leave port 22 alone. DATA_DIR must correspond to log_dir in honeypot.toml.
* Docker Desktop on Windows replaces client addresses. To keep them, set SSH_BIND_IP=127.0.0.1, SSH_PUBLIC_PORT=22022 and SSH_ENDPOINT=haproxy:tcp:2222:interface=0.0.0.0 in .env, then set `ssh_ip` and `ssh` in honeypot.toml. hnh accepts SSH there and relays it with a PROXY header, up to 128 sessions, retrying the port every minute. The SSH honeypot then needs hnh running.
* DATA_DIR must be on NTFS or a Linux filesystem. exFAT makes the Cowrie log read-only after a restart and events are lost.
* Set each service's `<name>_ip` to its intended LAN IPv4 interface and its numeric port to an unused port. Zero disables a listener. RDP and SMB default off. Run `hnh check-ports` while the monitor is stopped. It briefly binds configured ports and reports conflicts with owner info when available. At startup hnh skips failures and queues STATUS. Each accepted peer is closed immediately. After eight hits per IP per second, excess attempts are labeled and end that listener's current polling batch. No application reads or long-lived sessions.
* `hnh selftest --dry-run` uses ephemeral loopback ports, synthetic records and in-memory SQLite. `hnh tail` replays and follows Cowrie to stdout without touching live state. `hnh run --dry-run` uses a separate .dry database. Check a connection from a second owned device and compare the reported IP with the actual client. Docker Desktop may translate Cowrie source addresses. Confirm the .health probe and real Discord delivery before relying on alerts.
* The collector polls GetIpNetTable2 or /proc/net/arp every minute. Each new MAC, including the first snapshot, generates a LAN alert once per database. The bundled oui.txt covers selected prefixes only. A cache entry does not prove a Wi-Fi join. Silent clients, isolated guests and other subnets may be invisible. Randomized addresses can appear new. TP-Link API support is deferred to phase 2.

## Alerts and recovery

Default is dry run. For live operation set DRY_RUN=0 and supply DISCORD_WEBHOOK_URL or all four overrides DISCORD_WEBHOOK_SSH, DISCORD_WEBHOOK_LAN, DISCORD_WEBHOOK_MALWARE and DISCORD_WEBHOOK_STATUS. Each missing override falls back to the default. Keep values out of source control. Restart the task or unit after edits.

Every valid cowrie.* record is routed separately, including repeats and new event IDs. Uploads and downloads go to MALWARE. Attempted usernames and passwords are included, so a real password typed into the trap by mistake appears in the channel. Free-form message fields are omitted. Command inputs and file metadata may also contain sensitive data. Mentions and previews are disabled. Details are bounded and webhook paths redacted. Invalid records are skipped. Lines over 1 MiB can produce an oversized-record warning instead of details.

On `cowrie.log.closed` the monitor reads the named `.tty` file from `tty_dir` (default `data/cowrie/lib/cowrie/tty`). Set it to the host recording folder and grant the monitor read access. Keep recordings until the log has been processed. The SSH channel receives a separate replay with terminal output and direct commands in time order. Each replay line starts with `|`. Unlike the immediate summaries, replays include sensitive text in full. Control bytes and backticks are escaped. Missing or damaged files produce a notice with the available commands and output.

Replays over 1,900 bytes travel as `session.txt` attachments, split into numbered parts around 7 MiB. Each part is stored in SQLite before delivery, so a retry does not need the recording. Allow space for both the recordings and the queue.

SQLite commits the outbox with the cursor. Keep uncompressed cowrie.json.* rotations until processed. In-place shrink resets the offset. A truncate and regrowth between polls may be indistinguishable from an append. Delivery is at least once. A crash after a successful POST can repeat the alert. Messages sharing a URL stay ordered. Independent STATUS has priority. Waiting alerts for the same webhook are grouped, one per line, into messages of up to about 1,900 bytes, with at least two seconds between posts and longer when Discord's rate-limit headers ask for it. HTTP 429 honors the larger response delay and exponential backoff. If Discord refuses the content (400 or 413), the group is resent one alert at a time and the refused alert moves to the `rejected` table with a STATUS notice. Alerts are shown in a code block, and control characters as `\xNN`. The Windows SSH relay allows eight sessions per address and 128 in total. Network calls are synchronous and can delay polling. Monitor disk usage and backlog during outages.

STATUS reports start, stop, unexpected exit on restart, a six-hour heartbeat, a backlog at 30 pending and every ten minutes thereafter, ten minutes of SSH or LAN silence and recovery, and Cowrie probe failures and restarts. Quiet networks can trigger silence alerts. A stopped host cannot report its own failure.

## Verification

`blood test` covers routing, malformed inputs, bounded parser properties, webhook handling, retries, queue selection, burst limits and vendor fallback. Selftest also checks transactional rollback, health transitions and simulated rate limits. With Python 3 and psutil installed, run `python tests/replay.py` for synthetic recordings, then `python tests/host.py` and `python tests/host.py --bench` for isolated file-based restart tests and a synthetic benchmark. Python is only needed for these host tests and inside Cowrie.

Windows x64 dev build, 10,000 synthetic session.connect records through tail, in-memory SQLite and redirected stdout, including startup: 1.189 s, 8,407 events/s, 7.8 MiB ending RSS. This excludes durable disk writes and Discord latency. Python performance was not compared.
