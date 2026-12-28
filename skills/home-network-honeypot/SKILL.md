---
name: home-network-honeypot
description: Operate Cowrie in Docker and the Blood hnh host monitor on an authorized home network.
version: 2.0.0
author: ethanrxla
license: MIT
metadata:
  hermes:
    tags: [security, honeypot, homelab, wifi, cowrie, blue-team]
---

# Observe-only home network monitoring

Read README.md for prerequisites, Windows and Pop!_OS installation, service accounts and migration. Preserve the Cowrie guard, overlay and sensor agent. Do not execute captured material, visit reported links, probe other devices or change firewall, router or real SSH settings.

1. Check the configured working directory and log permissions. Cowrie alone runs in Compose. Keep port 2222 and hnh listeners on loopback until the owner selects a LAN interface. Leave Windows-owned RDP and SMB disabled.
2. Build with Blood 0.0.26 and Clang. Run blood check, blood lint, blood test, then hnh selftest --dry-run. Use hnh check-ports before starting hnh. Report conflicts and leave the owner process alone.
3. Check docker compose ps, Cowrie's .health and hnh tail. Run hnh run --dry-run to verify separate LAN, SSH, MALWARE and STATUS routing. Neighbor discovery is passive and incomplete. Never infer an individual's identity from a MAC.
4. Use a private .env and the Windows run.ps1 wrapper or Linux hnh.service. Check the default Discord route or all four overrides without printing values. Enable live delivery only with owner authorization. Do not publish logs, addresses, state files, webhooks or captured data.
5. For continuous operation use the supplied logon task or systemd unit. Verify recovery, the six-hour heartbeat, silence warnings, disk space and queue depth. Preserve the database and uncompressed rotations during an outage. Stop hnh before moving state. Do not run two monitors against one log and database.
