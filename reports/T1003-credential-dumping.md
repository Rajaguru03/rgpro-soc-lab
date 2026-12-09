# Incident Report — OS Credential Dumping (MITRE ATT&CK T1003)

| | |
|---|---|
| **Report ID** | RGPRO-IR-002 |
| **Technique** | [T1003 — OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) (sub: T1003.008 /etc/passwd and /etc/shadow) |
| **Tactic** | Credential Access |
| **Date/time (UTC)** | 2026-10-20 02:16–02:17 |
| **Severity** | High — successful read of the password hash store (lab, no real exposure) |
| **Status** | Closed — simulated, detection built and tuned |
| **Analyst** | rajaguru |

## 1. Summary

A simulated credential-dumping attack read `/etc/shadow` on the Wazuh
manager using three different tools. None of this was visible to Wazuh's
stock ruleset at a useful level, so **auditd telemetry was added** and a
**custom detection rule (100300)** was written and tuned. The result: every
dump attempt alerts at level 12, while the heavy legitimate read traffic
(PAM, sudo, Wazuh's own daemons) is suppressed.

## 2. Environment

| Role | Host | IP | Notes |
|---|---|---|---|
| Target / SIEM | `wazuh-manager` (Ubuntu 22.04 x86_64) | 192.168.64.9 | Wazuh manager 4.14.9, agent id 000 |

**New telemetry:** `auditd` installed on the manager with lab rules in
`/etc/audit/rules.d/rgpro.rules`:
```
-w /etc/shadow  -p r  -k rgpro_cred_access
-w /etc/gshadow -p r  -k rgpro_cred_access
-w /etc/passwd  -p wa -k rgpro_passwd_change
```
Wazuh ingests `/var/log/audit/audit.log` (added as a `<localfile>` of
`log_format audit`).

## 3. Attack detail

Script: `scripts/attacks/t1003-credential-dumping.sh`, run on the manager to
simulate an intruder with a shell reading the credential store three ways:

| Method | Command | Result |
|---|---|---|
| Direct read | `sudo cat /etc/shadow` | success |
| Exfil staging | `sudo cp /etc/shadow /tmp/...` (then removed) | success |
| NSS read | `getent shadow` | denied (EACCES) but attempted |

## 4. Detection

Source: `/var/log/audit/audit.log` → Wazuh → `scripts/wazuh-alerts.py`.

| Rule | Level | Count | Tool (audit.exe) |
|---|---|---|---|
| 100300 | 12 | 4 | /usr/bin/getent (attempts, denied) |
| 100300 | 12 | 2 | /usr/bin/cat |
| 100300 | 12 | 2 | /usr/bin/cp |

**8 alerts total, all T1003.008.** The `getent` events have
`success=no exit=-13`, showing the rule catches *attempted* access, not just
successful reads.

## 5. Evidence (sample alert)
```
2026-10-20 02:16:49 L12 rule 100300 Credential dumping: read of shadow/gshadow by /usr/bin/cat (auid 1000). T1003.008
    agent=wazuh-manager  mitre=T1003.008
    type=SYSCALL ... syscall=257 success=yes ... auid=1000 uid=0 euid=0 comm="cat" exe="/usr/bin/cat" key="rgpro_cred_access"
```

## 6. Analysis

- Two detection paths exist. The stock sudo rule (5402) catches
  `sudo cat /etc/shadow` because the command is logged — but only when sudo
  is used. The auditd-based rule 100300 catches the file access itself, so a
  direct root read (no sudo) is still detected.
- Detection fires on the *dumping tool* (cat/cp/getent), which survives even
  when the read is wrapped in sudo (sudo's own read is suppressed, the tool's
  is not).
- Attempts that fail with EACCES are still alerted — useful for catching
  lower-privileged recon.

## 7. Recommendations

1. **Restrict shadow access** — it is already 0640 root:shadow; ensure no
   service account is needlessly in the `shadow` group.
2. **Alert and respond** — pair rule 100300 with a Wazuh active-response or
   SOAR action (isolate host / notify) given its high fidelity after tuning.
3. **Protect the audit trail** — make audit rules immutable (`-e 2`) in
   production so an attacker can't quietly disable logging.

## 8. Detection engineering — custom rule + tuning

**Rule added:** `detections/t1003-credential-dumping.xml`
(`/var/ossec/etc/rules/`):

| Rule | Level | Purpose |
|---|---|---|
| 100300 | 12 | read of shadow/gshadow (audit key `rgpro_cred_access`) → T1003.008 |
| 100305 | 0 | **suppress** reads by legitimate processes |
| 100301 | 10 | modification of /etc/passwd (key `rgpro_passwd_change`) |

**The tuning problem (the key lesson):** the first version alerted on *any*
shadow read. Testing immediately showed heavy false positives — `/etc/shadow`
is read constantly as normal operation by:
- PAM's `unix_chkpwd` (every password check)
- `sudo`, `sshd`, `login`, `su`
- Wazuh's own daemons under `/var/ossec/bin/` (`wazuh-modulesd`,
  `wazuh-syscheckd`) during their security scans
- `systemd` (PID 1) when it starts a user's `user@.service` on login —
  found later, after a VM reboot + SSH login fired two L12 alerts

Rule 100305 suppresses those known-good readers to level 0 (via a pcre2
allowlist on `audit.exe`), so only reads by *other* binaries — the actual
dumping tools — alert. The allowlist was built iteratively: each test
surfaced another legitimate reader (modulesd, then syscheckd), and widening
the Wazuh entry to the whole `/var/ossec/bin/` directory covered the rest.

**Trade-off noted:** the allowlist trusts specific binaries, so a dump by a
compromised whitelisted binary (e.g. a replaced Wazuh daemon) would be
suppressed — but Wazuh FIM would separately flag that binary's modification.

**Validation:** after tuning, `sudo cat /etc/shadow` produced exactly one
alert (the `cat` read); the simultaneous `sudo`/`unix_chkpwd`/`/var/ossec/bin`
reads were all suppressed. The full attack script then alerted cleanly on
`cat`, `cp`, and `getent`.

## 9. References
- MITRE ATT&CK: T1003, T1003.008
- auditd: `/etc/audit/rules.d/rgpro.rules`; Wazuh base audit rule 80700
- Custom rule: `detections/t1003-credential-dumping.xml`
- Attack script: `scripts/attacks/t1003-credential-dumping.sh`
- Triage tool: `scripts/wazuh-alerts.py`
