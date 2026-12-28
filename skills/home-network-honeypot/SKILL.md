---
name: home-network-honeypot
description: Use when turning a home network into a honeypot that logs who joins.
version: 1.0.0
author: ethanrxla
license: MIT
metadata:
  hermes:
    tags: [security, honeypot, homelab, wifi, cowrie, blue-team]
---

# Home network honeypot

Turn a network the user owns into a honeypot with
https://github.com/ethanrxla/home-network-honeypot: an open-looking bait WiFi that logs every
device that joins, and optionally a fake SSH server (Cowrie) that records what attackers type.

## When to Use
- User wants to see who joins a bait/guest WiFi, catch neighbours or scanners, or run an SSH
  honeypot at home.
- Only on a network and router the user owns and administers. Never on shared, school, work or
  someone else's network; if ownership is unclear, ask before doing anything.

## Pick the bait network (ask the user)
- **A. Router guest WiFi** (TP-Link Archer/Deco supported via `tplinkrouterc6u`; other routers
  fall back to the ARP table). Guest SSID with a weak/public password, client isolation ON.
- **B. A PC hotspot** from a spare WiFi card (load the `pc-hotspot` skill /
  https://github.com/ethanrxla/PC-Hotspot). This is the safer choice: the bait network is
  physically separate from the home LAN, and the dashboard already logs joins, DNS and TLS-SNI
  per device and can push Tor/VPN routing on whatever joins. Use the collector only if they also
  want router-side data.

## Layer 1: WiFi collector (`collector/`)
1. **Isolation first.** In the router admin, enable the guest network with "allow guests to see
   each other and access my local network" OFF. Confirm before going further:
   ```bash
   cd collector && python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -r requirements.txt && cp .env.example .env         # user fills ROUTER_* in .env
   python scratch/check_guest.py      # guest_2g_enable / guest_5g_enable / guest_clients_total
   python scratch/probe_guest.py      # dumps guest/isolation keys the router exposes
   ```
   If isolation can't be confirmed, say so and don't call the setup done: a bait network that
   can reach the LAN is a hole, not a honeypot.
2. `.env`: `ROUTER_HOST`, `ROUTER_USERNAME`, `ROUTER_PASSWORD` (user types these; never echo them),
   `DASHBOARD_URL` + `INGEST_TOKEN`, `POLL_SECONDS` (120), `LAN_SUBNET` for the ARP fallback.
3. The repo has **no dashboard**. `collector.py` POSTs
   `{"devices":[{mac, ip, hostname, connection_type, vendor}], "source": ...}` with
   `Authorization: Bearer <INGEST_TOKEN>` to `DASHBOARD_URL/api/ingest` every poll. Offer one:
   - smallest: a ~30-line Flask/FastAPI receiver that checks the token, stores snapshots in SQLite,
     and alerts (e.g. Discord webhook) when a new MAC appears with `connection_type` guest;
   - or edit `post_snapshot()` to write a local JSON log instead.
   Ask which before building.
4. Run `python collector.py`. It prints `router=N arp=N merged=N` each poll. Verify the first
   snapshot reaches the receiver, then have the user join the bait SSID with a phone and confirm
   it shows up tagged as guest. First run downloads the MAC vendor DB (needs internet).
5. Keep it running: systemd service on Linux, Task Scheduler at logon on Windows.

## Layer 2: Docker sensors (independent of the collector)
1. Use Docker Desktop with Linux containers or Docker Engine with Compose v2,
   Python 3.10+ and Paramiko for the self-test. See the root README for prerequisites.
2. Run `scripts/start.ps1` on Windows or `./scripts/start.sh` on Linux.
   The first run creates the root .env. Keep DRY_RUN=1, choose private DATA_DIR
   and LAN_BIND_IP, and set unwanted ports to 0. Keep real SSH off 22.
3. Start again. Review skipped ports and container status. Firewall commands
   are suggestions only. Never forward LAN canaries or expose them over IPv6.
4. Run the matching scripts/selftest.ps1 or scripts/selftest.sh. Require a
   fresh dry-run login and every selected LAN service in alerter output.
   Verify source addresses from a second owned device before trusting attribution.
5. The owner creates a webhook in private #honeypot and fills the root .env.
   Never echo it. Stop with scripts/stop.ps1 or scripts/stop.sh, switch to
   DRY_RUN=0 and restart. Confirm every event arrives and check the six-hour heartbeat.
   Optional DISCORD_WEBHOOK_SSH, _LAN, _MALWARE and _STATUS overrides use
   the default webhook when blank. Keep the SQLite queue private.
6. Explain that TCP 22 → 2222 exposes Cowrie to the internet. The owner
   reserves the PC address and handles forwarding. If port translation is
   unavailable, leave forwarding off unless the owner verifies the README same-port setup. Never expose the real SSH daemon.
   Keep the synthetic bait files fabricated and the observe-only guard enabled.

## Rules
- Observe and log only. No counter-attacks, no scanning or exploiting devices that join, no
  attempting to identify people behind MACs beyond vendor lookup.
- Logs contain neighbours' device info: keep them local, don't post MACs/IPs publicly.
- Don't commit `.env`, router passwords, webhook URLs or `cowrie.json` logs.
