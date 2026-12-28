# Home network honeypot

Cowrie records SSH sessions. OpenCanary watches unused LAN ports. A separate
Python alerter reads both logs and sends alerts to a private Discord channel.
The [TP-Link collector](#tp-link-collector) runs independently.

## Run on Windows 11 or Pop!_OS

Use Docker Desktop with WSL2 and Linux containers, or rootful Docker Engine
with the Compose v2 plugin. Install Python 3.10+ on the host (including
the Windows `py` launcher). The local self-test uses Paramiko. Run from
the repo root. On Pop!_OS install `python3-venv` and `iproute2` if missing.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install paramiko
.\scripts\start.ps1
```

**Pop!_OS**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install paramiko
./scripts/start.sh
```

The first start creates `.env` and stops. Edit it locally using plain
`KEY=value` lines without quotes. Leave `DRY_RUN=1` and the webhook blank.
Choose a private, dedicated `DATA_DIR`, e.g. `D:/honeypot-data` or
`~/honeypot-data`. Default `./data` is ignored. The two boots only share
logs and the SQLite queue if both paths refer to the same mounted storage.
Use a filesystem supporting Docker bind mounts, UID 999 writes and atomic
renames, plus SQLite locking. Run only one writer at a time. The Linux launcher assigns the sensor subdirectories to UID 999.
Check available space and prune old logs and quarantined files offline.

Set `LAN_BIND_IP` to the PC's LAN IPv4 address, e.g. `10.0.0.208`. The
default `0.0.0.0` publishes on **all IPv4 interfaces** including VPNs.
Restrict access to the trusted subnet at the firewall before starting.
Docker publishing can bypass UFW. Check Docker forwarding rules and IPv6
exposure too. **Never forward canary ports on the router.**

The defaults are FTP 21, Telnet 23, HTTP 80 (NAS login), MySQL 3306,
Redis 6379 and VNC 5900. RDP defaults to 3389 on Linux and off on Windows.
For an existing Windows .env set RDP_PORT=0 to keep real RDP private. On Linux only, OpenCanary's TCP
banner module logs connections to SMB port 445 without running a share
or negotiating SMB. Windows keeps 445. Change any `*_PORT` to remap
the host port or set it to 0 to disable it. Cowrie SSH uses
`SSH_BIND_IP=0.0.0.0` and `SSH_PUBLIC_PORT=2222`. Cowrie Telnet and direct forwarding are disabled.

## PC verification checklist

1. Run **`.\scripts\start.ps1`** or **`./scripts/start.sh`** again. The script
   checks ports, reports busy owners where permissions allow, generates
   `.honeypot.json`, builds sequentially, starts Compose and prints status.
   Check all intended services are up and review skipped listeners. Windows
   prints Private-profile firewall commands for review only. Apply only
   needed rules. Keep LAN rules limited to LocalSubnet.
2. Once ready, run **`.\scripts\selftest.ps1`** or **`./scripts/selftest.sh`**
   in the activated environment. Require PASS. It uses disposable SSH credentials,
   exercises each published local canary and checks fresh dry-run alerter logs.
   It compares the actual client socket address with the Cowrie peer for
   that unique login. A PASS checks delivery. Investigate any IP warning below.
3. Check `docker compose -f docker-compose.yml -f .honeypot.json logs --tail 30 alerter`
   privately. Expect separate SSH events, LAN events with container
   ports and a STATUS startup message. Check `cowrie/log/cowrie/cowrie.json`,
   `canary/opencanary.log` and `state/alerts.sqlite3` under DATA_DIR. Verify the
   hook with `whoami` and `hostname` in a disposable local SSH session.
   Confirm outbound connections are blocked before forwarding anything.
4. From another owned LAN device try a junk SSH login to Cowrie and open
   the fake HTTP login. Compare both source IPs with that device's LAN IP.
   A local loopback mismatch alone is inconclusive. If Docker Desktop rewrites
   remote peers to a gateway address, stop the Windows stack and run the same
   bindings on native Pop!_OS Docker Engine with direct port publishing and
   no proxy. Repeat both remote checks before forwarding. Confirm persistence after
   stop/start. Use `.\scripts\stop.ps1` or `./scripts/stop.sh` before
   changing settings or switching boots. Retain the generated override until stop.
5. In Discord open private **#honeypot → Edit Channel → Integrations →
   Webhooks → New Webhook**, select that channel and copy the URL into
   `DISCORD_WEBHOOK_URL` in the root .env. Stop, set `DRY_RUN=0` and start.
   Verify each selected channel and the next heartbeat. Never share .env, expanded
   Compose config, inspect dumps, logs or screenshots containing the webhook.

## Continuous alerts

Every Cowrie event and LAN hit gets its own message, including repeated
attempts. Create separate private webhooks as desired. Each blank setting
uses `DISCORD_WEBHOOK_URL`.

| Optional setting | Events |
| --- | --- |
| `DISCORD_WEBHOOK_SSH` | Connect, each login, client, commands, close and other SSH events |
| `DISCORD_WEBHOOK_LAN` | OpenCanary hits |
| `DISCORD_WEBHOOK_MALWARE` | Downloads and uploads with available URLs, filenames and SHA-256 |
| `DISCORD_WEBHOOK_STATUS` | Start, stop, restart, health, backlog and six-hour heartbeat |

Live alerts and log offsets commit together in SQLite. Each webhook drains
in order. Failed requests stay queued with exponential backoff and Discord
retry delays. A crash after delivery but before acknowledgment can repeat a
message. A broken webhook blocks its queue until fixed. Keep free disk space
and monitor log rotation during downtime. At 30 pending messages STATUS reports
the count up to once per ten minutes. Give STATUS a separate webhook for timely
warnings. A queued shutdown notice may arrive on restart. Dry runs advance
log positions and print new events locally, leaving existing live alerts queued.

All containers use `restart: unless-stopped`. Health probes record listener
state and process start times without exposing the Docker socket. A sensor
restart can indicate a crash or planned maintenance. Ten minutes of log silence
triggers a separate warning even on an idle LAN. Logging again clears it.
An alerter crash is reported on restart. No alerts can leave while the host
is offline. Switching boots creates a monitoring gap until Docker and the
stack are up again. Enable Docker startup, verify after reboot and disable
automatic suspend on AC in Pop!_OS Power settings. On Windows the launcher
prints these optional elevated PowerShell commands without running them.

```powershell
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
```

## Internet SSH and safety

Only monitor networks you administer. **Never forward real SSH.** Keep it off the
selected LAN binding on both boots. Reserve the Ethernet device's DHCP
address (e.g. 10.0.0.208) in the gateway. In the
[Xfinity app](https://www.xfinity.com/support/articles/xfi-port-forwarding)
open WiFi → View WiFi equipment → Advanced settings → Port forwarding →
Add port forward. Select the PC and Manual Setup. Only if separate fields
exist, map external **TCP 22** to internal **TCP 2222**. If there is only
one port field, leave forwarding off unless the same-port setup below is
verified. A range of 22–2222 is unsafe.

**Optional same-port setup, owner only.** If real OpenSSH owns wildcard
port 22, the launcher reports the conflict and skips Cowrie. Keep a working
Tailscale session open and have local console access. In elevated PowerShell
get the PC address with `tailscale ip -4`. Back up
`C:\ProgramData\ssh\sshd_config`. Replace all global ListenAddress entries
before any Match block with the following, substituting the actual Tailscale
IPv4 for the placeholder. Remove wildcard and IPv6 listeners.

```text
AddressFamily inet
ListenAddress <TAILSCALE_IPV4>:22
```

Validate with `sshd.exe -t` before restarting sshd. Verify a second Tailscale
login and inspect `Get-NetTCPConnection -LocalPort 22 -State Listen` before
closing the first session. Set `SSH_BIND_IP=10.0.0.208` and `SSH_PUBLIC_PORT=22`
in .env, start and verify Cowrie owns that exact LAN endpoint. Only then
forward TCP 22 to that device on 22. If either listener conflicts or the
test fails, leave forwarding off.
Verify from an owned off-LAN device using junk credentials. Remove the
forward before repurposing the port or booting an unverified OS.

Cowrie is internet-exposed once forwarded. Keep the host isolated, patched
and free of other sensitive workloads. The Docker overlay uses local
emulation, passes no AWS credentials, disables Cowrie Discord output and
adds a Linux syscall filter blocking outbound connect and addressed sendto.
Keep host egress restrictions in place as defense in depth. Observe only.
Never fetch attacker URLs, execute artifacts, scan or contact sources.

Treat all content as hostile and private. Discord receives IPs, attempted
credentials, commands and file metadata. Alerts abbreviate long fields.
Keep original logs, quarantined files and the queue private.

Run offline tests with `python -m unittest discover -s tests -v`.

## TP-Link collector

- **Network/wifi layer** (`collector/`) — polls your router for connected
  clients, tags devices by network segment (main wifi / guest wifi / wired),
  and ships snapshots to a dashboard. Point the guest SSID's password at
  something weak/public ("Free WiFi", etc.) and anything that joins is worth
  a look.
Built against a TP-Link router via [tplinkrouterc6u](https://github.com/AlexandrErohin/TP-Link-Archer-C6U),
which supports a range of TP-Link Archer/Deco models. If your router isn't
supported, `scan_arp()` (reading the local ARP table) still works as a
fallback/supplement, or you can add another backend.

## What it does

- `collector/collector.py` — polls the router on an interval, merges results
  with the local ARP table, resolves MAC vendors, and POSTs a JSON snapshot
  to `DASHBOARD_URL/api/ingest`.
- `collector/scratch/` — small one-off scripts used to explore what your
  router's admin API exposes for guest-network / client-isolation settings
  (handy when setting this up against a router model for the first time).

This repo does **not** include a dashboard server — bring your own endpoint
that accepts `POST /api/ingest` with `{"devices": [...], "source": "..."}`
and a `Bearer` token, or adapt `post_snapshot()` to whatever you're using.

## Setup

```bash
cd collector
python -m venv .venv
.venv/Scripts/activate   # or `source .venv/bin/activate` on Linux/macOS
pip install -r requirements.txt
cp .env.example .env
# edit .env with your router's admin credentials and your dashboard URL/token
python collector.py
```

## Configuration (`.env`)

| Variable | Description |
|---|---|
| `PROJECT_NAME` | Label printed in logs, cosmetic only |
| `ROUTER_HOST` | Router admin URL, e.g. `http://192.168.0.1` |
| `ROUTER_USERNAME` / `ROUTER_PASSWORD` | Router admin login |
| `DASHBOARD_URL` | Where snapshots get POSTed |
| `INGEST_TOKEN` | Bearer token for the dashboard's ingest endpoint |
| `POLL_SECONDS` | Poll interval, default 120 |
| `LAN_SUBNET` | Subnet used to filter the ARP fallback scan |

**Set up guest-network client isolation on your router first** if you're
using this as a honeypot — you want joining devices logged and observed, not
able to reach the rest of your LAN. The `scratch/` scripts can help confirm
your router's isolation settings are actually on.

## Safety / scope

This is meant for your own network that you administer. Don't point it at a
network you don't own or don't have permission to monitor.
