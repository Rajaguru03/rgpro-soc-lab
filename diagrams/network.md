# RgPro — Network & Data-Flow Diagram

## Lab topology (UTM shared network, 192.168.64.0/24)

```
                      macOS host (Apple Silicon, 8 GB)
                      UTM hypervisor · host = 192.168.64.1
   ┌───────────────────────────────┬───────────────────────────────┐
   │                               │                               │
┌──┴───────────────────────┐   ┌───┴───────────────────────────────┐
│  Kali-attacker            │   │  wazuh-manager                    │
│  Ubuntu 22.04 ARM64       │   │  Ubuntu 22.04 x86_64 (emulated)   │
│  user: attacker           │   │  user: wazuh-manager              │
│  192.168.64.8             │   │  192.168.64.9                     │
│                           │   │                                   │
│  tools: hydra, nmap, ...  │   │  Wazuh manager 4.14.9 (no indexer)│
│                           │   │  local agent id 000 (self-monitor)│
│                           │   │  auditd (execve + file watches)   │
└───────────┬───────────────┘   └───────────────┬───────────────────┘
            │                                   │
            │   (1) T1110 SSH brute force        │
            │   hydra ──────────────────────────▶│  sshd:22
            │                                   │
            │   T1003 / T1059 run locally on the manager
            │   (post-compromise simulation) ───┤
            │                                   ▼
            │                        ┌──────────────────────────┐
            │                        │ Telemetry sources        │
            │                        │  • journald (sshd, sudo) │
            │                        │  • /var/log/audit/audit.log
            │                        └───────────┬──────────────┘
            │                                   ▼
            │                        ┌──────────────────────────┐
            │                        │ Wazuh analysisd          │
            │                        │  stock rules + custom:   │
            │                        │  100100/100101 (T1110)   │
            │                        │  100300/100305 (T1003)   │
            │                        │  100400       (T1059)    │
            │                        └───────────┬──────────────┘
            │                                   ▼
            │                        /var/ossec/logs/alerts/alerts.json
            │                                   │
            │                                   ▼
            │                        scripts/wazuh-alerts.py  (triage)
            │                                   │
            │                                   ▼
            │                        reports/*.md  (incident reports)
```

## Flow summary

1. **Attack** — from the attacker VM (network, e.g. SSH brute force) or run
   locally on the manager (post-compromise actions: credential dump, shell).
2. **Telemetry** — journald (sshd/sudo/PAM) and auditd (file watches + execve)
   feed the manager's local Wazuh agent.
3. **Detection** — Wazuh `analysisd` evaluates stock + custom rules and writes
   matches to `alerts.json`.
4. **Triage** — `wazuh-alerts.py` reads `alerts.json` (filter by level, rule,
   MITRE technique, source IP, time; summary; live follow).
5. **Report** — each detected technique is written up in `reports/`.

See `README.md` for why the stack is manager-only and why the attacker runs
Ubuntu ARM64 rather than Kali.
