# RgPro — Home SOC Lab & Detection Engineering

A hands-on blue-team portfolio project: deploy a SIEM, simulate real attacks
mapped to MITRE ATT&CK, build detections for them, and document each as an
incident report.

![RgPro lab architecture: attacker VM, Wazuh manager pipeline, and the three detected ATT&CK techniques](diagrams/architecture.png)

## Results at a glance

A self-contained detection-engineering lab built on Apple Silicon: a Wazuh
manager (self-monitored) and an attacker VM, with every attack driven
end-to-end from **execution → telemetry → custom detection → incident
report**. Three ATT&CK techniques were simulated and detected with tuned,
custom Wazuh rules.

| Technique | Attack (script) | Telemetry | Custom rule(s) | Report |
|---|---|---|---|---|
| **T1110** Brute Force | SSH spray via `hydra` | sshd/journald | `100100`/`100101` — low-and-slow SSH brute force | [RGPRO-IR-001](reports/T1110-ssh-bruteforce.md) |
| **T1003** Credential Dumping | read `/etc/shadow` (`cat`/`cp`/`getent`) | **auditd** file watch | `100300` + `100305` (FP-tuned suppression) | [RGPRO-IR-002](reports/T1003-credential-dumping.md) |
| **T1059** Command/Shell Abuse | reverse-shell tooling (`mkfifo`+`nc`) | **auditd** execve | `100400` — reverse-shell tool execution | [RGPRO-IR-003](reports/T1059-command-abuse.md) |

**Triage:** no web dashboard — alerts are read from `alerts.json` with a
purpose-built, stdlib-only Python viewer, `scripts/wazuh-alerts.py` (filter
by level / rule / MITRE technique / source IP / time; `--summary`; `-f` live
follow).

**Detection-engineering highlights** (the real learning, documented in each
report):
- **T1110** — the stock rules only catch *fast* brute force (8 fails / 120s);
  added rules to catch *low-and-slow* campaigns over a 30-min window. Learned
  Wazuh frequency correlation needs `if_matched_sid`, not `if_matched_group`.
- **T1003** — a naive "alert on any shadow read" is pure noise (PAM, sudo,
  sshd and Wazuh itself read it constantly); tuned it with a `pcre2`
  allowlist so only *unexpected* readers alert.
- **T1059** — hit a real Wazuh limitation (rules can't match audited command
  *arguments* on this build); pivoted to matching the reverse-shell *tooling*
  via `audit.exe`, and handled Ubuntu's `nc` → `nc.openbsd` symlink.

## Architecture
- **Attacker VM**: Ubuntu 22.04 Server **ARM64**, virtualized via UTM
  (native Apple Silicon speed). Hostname/user `attacker`, IP 192.168.64.8
  (DHCP). Attack tools installed via apt (nmap, hydra, ...) — this is the
  "Kali-equivalent" box. See "Why Ubuntu not Kali" below.
- **Victim/Manager VM**: Ubuntu 22.04 x86_64, emulated via UTM (host is
  Apple Silicon, 8GB RAM) — this VM runs the **Wazuh manager** and is
  also monitored by its own local agent (`agent id 000`). IP 192.168.64.9
  (DHCP, verify with `ip a`). Login user `wazuh-manager`.
- **SIEM**: **Wazuh manager only** — no Wazuh indexer/dashboard.
  Alerts are read from `/var/ossec/logs/alerts/alerts.json`.
- **Network**: both VMs on UTM's shared network (192.168.64.0/24); the Mac
  host is 192.168.64.1. Attacker → Manager attacks traverse this subnet.

### Why Ubuntu ARM64, not Kali, for the attacker
Kali 2026.2's installer would not render in UTM on Apple Silicon — black
screen right after GRUB hands off to the kernel, on BOTH the QEMU and
Apple Virtualization backends. Root cause: the bleeding-edge Kali kernel's
DRM/KMS modesetting fails to bind to the virtual GPU, blanking the display
(a known regression pattern with very new kernels in VMs). Kali's live
ARM64 ISO is torrent-only and there's no prebuilt QEMU ARM64 image, so the
installer was the only option. Ubuntu 22.04's older, battle-tested LTS
kernel renders fine. For an attacker box the distro is irrelevant — the
tools (nmap, hydra, etc.) all have ARM64 builds and the skills shown
(recon, brute-force, reading the resulting Wazuh alerts) are identical.

### Why manager-only (no indexer/dashboard)
The full Wazuh "all-in-one" stack bundles an OpenSearch-based indexer,
which is a heavy JVM process. On an 8GB host Mac running an **emulated**
x86_64 VM (QEMU TCG, not hardware-accelerated — Apple Silicon can't
virtualize x86_64 natively), the indexer install caused a full kernel
lockup (`rcu_sched self-detected stall`, `watchdog timeout`) under CPU
starvation. The manager itself is a lightweight C daemon and runs fine.
Trade-off: no web dashboard — alerts are triaged via `alerts.json`
instead (see `scripts/wazuh-alerts.py`).

See [`diagrams/network.md`](diagrams/network.md) for the network / data-flow diagram.
The architecture image is rendered from [`diagrams/architecture.html`](diagrams/architecture.html).

## Plan
1. [x] Boot the `Linux` VM in UTM, confirm SSH access
2. [x] Install Wazuh manager (manager only — indexer/dashboard skipped, see above)
3. [x] Confirm manager is alive and generating alerts (`alerts.json`) —
       SCA (CIS Ubuntu 22.04 Benchmark) ran automatically; real local
       events (`sudo` usage, PAM logins) are being mapped to MITRE
       ATT&CK out of the box (e.g. T1548.003, T1078)
4. [x] Build a simple alert viewer/triage script (Python) since there's
       no web dashboard — `scripts/wazuh-alerts.py` (stdlib only). Filters
       by level, rule, MITRE technique, group, source IP, time window and
       regex; `--summary` for counts; `-f` to follow live. Run it with
       `sudo` on the manager, e.g. `sudo ./wazuh-alerts.py --mitre T1110 --since 1h`
5. [x] Set up attacker VM (Ubuntu 22.04 ARM64 — Kali wouldn't render, see
       "Why Ubuntu ARM64" above). SSH confirmed from Mac at 192.168.64.8
6. [ ] Install a Wazuh **agent** on a dedicated victim target (don't rely
       solely on the manager's self-monitoring) + Sysmon-equivalent
       telemetry if Windows is used
7. [ ] Simulate attacks from Kali using Atomic Red Team:
   - [x] T1110 — Brute Force (SSH via hydra, detected — see `reports/T1110-ssh-bruteforce.md`)
   - [x] T1003 — Credential Dumping (auditd + rule 100300, tuned — see `reports/T1003-credential-dumping.md`)
   - [x] T1059 — Command/Shell Abuse (auditd execve + rule 100400 — see `reports/T1059-command-abuse.md`)
8. [x] Write/tune a custom Wazuh detection rule per technique (`detections/`)
       - [x] T1110: low-and-slow SSH brute force (`detections/t1110-ssh-bruteforce.xml`, rules 100100/100101)
       - [x] T1003: credential dumping via auditd (`detections/t1003-credential-dumping.xml`, rules 100300/100305, FP-tuned)
       - [x] T1059: reverse-shell tooling via auditd (`detections/t1059-command-abuse.xml`, rule 100400)
9. [x] Write an incident report per detected attack (`reports/`) — T1110, T1003, T1059 done
10. [x] Finalize README as a case study (see "Results at a glance" above).
        Alert excerpts are embedded in each report; add terminal screenshots
        to `reports/` if desired for extra polish

## Folder layout
- `docs/` — setup notes, configs, references
- `detections/` — custom Wazuh rules, one file per ATT&CK technique
- `scripts/` — automation (attack runner, log parser, enrichment)
- `reports/` — incident reports, one per simulated attack
- `diagrams/` — architecture/network diagrams

## VM notes
- UTM VM name: `wazuh-manager` — x86_64, emulated (host is Apple Silicon, 8GB RAM).
  Rebuilt 2026-10-18 (the original `Linux` VM is gone); runs Wazuh manager 4.14.9
- Attacker UTM VM name: `Kali-attacker` (actually Ubuntu ARM64, see above)
- Hardware: 2 CPU cores (must be set explicitly — UTM's "Default" CPU
  Cores field silently means 1, which fails Wazuh's hardware check),
  4GB RAM
- OS: Ubuntu Server 22.04.5 LTS
- Login user: `wazuh-manager`
- SSH: enabled (`openssh-server` installed, `ssh` service active)
- IP: DHCP, changes on reboot — always verify with `ip a` before connecting
- Disk: Ubuntu's installer only allocates ~half the disk to the root LV;
  expanded with `sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` (~17GB)
- Boot gotcha: an interrupted install left the EFI partition empty, so the
  VM dropped to the UEFI `Shell>`. Fix was a full reinstall from
  `vm-images/ubuntu-22.04-server-amd64.iso`. Under emulation, wait for
  "Reboot Now" and eject the ISO before rebooting, or it boots the
  installer again
- Network gotcha (original VM): this VM was first installed with no network adapter
  attached (to skip a slow/hanging "download updates" installer step),
  so cloud-init never wrote a netplan config for `enp0s1`. Static config
  lives at `/etc/netplan/01-netcfg.yaml` (DHCP + explicit DNS 1.1.1.1/
  8.8.8.8, since the default had no nameservers and all package installs
  failed with "Could not resolve host"). Not needed on the rebuilt VM,
  which was installed with the network attached
- `wazuh-manager.service` needs `TimeoutStartSec=300` (override at
  `/etc/systemd/system/wazuh-manager.service.d/override.conf`) — the
  default ~90s systemd timeout isn't enough under emulation, even once
  the service is otherwise healthy. Create it *before* running the install
  script, since the script starts the service
- Vulnerability detection is **disabled** in `/var/ossec/etc/ossec.conf`
  (`<vulnerability-detection>` and `<indexer>` set to `<enabled>no`). In
  Wazuh 4.8+ it downloads a ~12GB CVE feed (`/var/ossec/tmp`,
  `/var/ossec/queue/vd`) and only reports to the indexer, which we don't
  run. On first start it filled the 17GB root disk to 100% within ~10 min
  - Cleanup: `sudo find /var/ossec/tmp -mindepth 1 -delete` and
    `sudo rm -rf /var/ossec/queue/vd` (not `sudo rm -rf /var/ossec/tmp/*`:
    the `*` is expanded by your non-root shell, which can't read that
    directory, so nothing gets deleted)
- Install script: `scripts/install-wazuh-manager-light.sh` (manager-only;
  the original `install-wazuh-manager.sh`, which runs Wazuh's all-in-one
  installer, is kept for reference but caused the VM to crash — see
  Architecture notes above)
