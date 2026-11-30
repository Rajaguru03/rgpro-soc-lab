# Incident Report — SSH Brute Force (MITRE ATT&CK T1110)

| | |
|---|---|
| **Report ID** | RGPRO-IR-001 |
| **Technique** | [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) (sub: T1110.001 Password Guessing) |
| **Tactic** | Credential Access |
| **Date/time (UTC)** | 2026-10-18 23:46:17 – 23:46:33 |
| **Severity** | Medium — attack detected, no account compromised |
| **Status** | Closed — simulated, detection confirmed |
| **Analyst** | rajaguru |

## 1. Summary

A controlled SSH brute-force attack was launched from the lab attacker VM
against the Wazuh manager to validate detection of MITRE ATT&CK **T1110**.
The Wazuh manager (self-monitoring, agent id 000) detected the activity in
real time, generating **58 alerts** including two distinct brute-force
escalation alerts (rules 5712 and 5763). **No credentials were
compromised** — hydra reported "0 valid password found" for both phases.

## 2. Environment

| Role | Host | IP | Notes |
|---|---|---|---|
| Attacker | `Kali-attacker` (Ubuntu 22.04 ARM64) | 192.168.64.8 | hydra v9.2 |
| Target / SIEM | `wazuh-manager` (Ubuntu 22.04 x86_64) | 192.168.64.9 | Wazuh manager 4.14.9, agent id 000 |

Both hosts are on UTM's isolated 192.168.64.0/24 network. SSH password
authentication was enabled on the target.

## 3. Attack detail

Tool: `hydra` (THC). Script: `scripts/attacks/t1110-ssh-bruteforce.sh`.
A 20-password lab wordlist (`rgpro-passwords.txt`) was used; the real
password was deliberately **not** included.

| Phase | Command | Username | Intent |
|---|---|---|---|
| 1 | `hydra -l admin -P rgpro-passwords.txt -t 4 -V ssh://192.168.64.9` | `admin` (non-existent) | Drive the "non-existent user" chain |
| 2 | `hydra -l wazuh-manager -P rgpro-passwords.txt -t 4 -V ssh://192.168.64.9` | `wazuh-manager` (valid) | Drive the "valid user, wrong password" chain |

~4 parallel tasks each; both completed in ~15 seconds total.

## 4. Detection

Source of truth: `/var/ossec/logs/alerts/alerts.json`, triaged with
`scripts/wazuh-alerts.py`. All 58 alerts had `srcip=192.168.64.8`.

**Alerts by rule:**

| Rule | Level | Description | Count | Phase |
|---|---|---|---|---|
| 5710 | 5 | sshd: Attempt to login using a non-existent user | 25 | 1 |
| 5760 | 5 | sshd: authentication failed | 19 | 2 |
| 5503 | 5 | PAM: User login failed | 7 | 2 |
| 2502 | 10 | syslog: User missed the password more than one time | 4 | 2 |
| **5712** | **10** | **sshd: brute force trying to get access to the system. Non existent user** | **1** | **1** |
| 5551 | 10 | PAM: Multiple failed logins in a small period of time | 1 | 2 |
| **5763** | **10** | **sshd: brute force trying to get access to the system. Authentication failed** | **1** | **2** |

The two bolded rules (5712, 5763) are the correlation/escalation alerts —
Wazuh raising a level-10 alert once the underlying level-5 failures crossed
a frequency threshold. These are the detections that matter for T1110.

**MITRE mapping produced by Wazuh:**

| Technique | Count |
|---|---|
| T1110.001 Password Guessing | 51 |
| T1021.004 SSH (Remote Services: SSH) | 44 |
| T1110 Brute Force | 7 |

## 5. Evidence (sample alerts)

Escalation alert, non-existent user phase:
```
2026-10-18 23:46 L10 rule 5712 sshd: brute force trying to get access to the system. Non existent user.
    agent=wazuh-manager  src=192.168.64.8  mitre=T1110 Brute Force
```
Escalation alert, valid user phase:
```
2026-10-18 23:46 L10 rule 5763 sshd: brute force trying to get access to the system. Authentication failed.
    agent=wazuh-manager  src=192.168.64.8  user=wazuh-manager  mitre=T1110 Brute Force
    Oct 18 23:46:22 wazuh-manager sshd[57554]: Failed password for wazuh-manager from 192.168.64.8 port 41688 ssh2
```

## 6. Analysis

- Detection was **immediate** and **correctly attributed** to the source IP.
- Both attack variants were caught: unknown-username spraying (5710→5712)
  and valid-username guessing (5760→5763), plus PAM's independent view
  (5503/5551/2502) — good corroboration across decoders.
- Wazuh's out-of-the-box ruleset was sufficient; no custom rule was needed
  to detect this technique. (A custom rule to *tune* the response is
  explored in `detections/`.)
- Out-of-scope but noted: the brute force succeeded in generating noise but
  not access; a real attacker using a larger wordlist over a longer window
  could evade the frequency threshold (see recommendations).

## 7. Recommendations

1. **Disable SSH password authentication**; use keys only
   (`PasswordAuthentication no`). Eliminates this technique entirely.
2. **Rate-limit / block** repeat offenders (fail2ban, or Wazuh
   active-response to add an iptables drop for the source IP).
3. **Restrict SSH exposure** — firewall to known management hosts.
4. **Detection tuning:** the default 5712/5763 threshold catches fast
   attacks; add a slow-brute-force rule (lower frequency, longer timeframe)
   to catch low-and-slow attempts. See `detections/`.

## 8. Detection engineering — custom rule

**Gap:** the stock escalation rules (5712/5763) fire only on 8 failures in
**120 s** — a fast attack. A low-and-slow attacker who spaces guesses wider
than 120 s never trips them.

**Rule added:** `detections/t1110-ssh-bruteforce.xml`, deployed to
`/var/ossec/etc/rules/`:

| Rule | Level | Trigger | Covers |
|---|---|---|---|
| 100100 | 12 | 12x rule 5710, same source IP, in 1800 s | non-existent users |
| 100101 | 12 | 12x rule 5760, same source IP, in 1800 s | valid user, wrong password |

Both tag T1110 and sit above the stock level-10 alerts (a sustained campaign
is treated as more serious than a short burst).

**Debugging note (kept for the record):** the first version used
`<if_matched_group>authentication_failed</if_matched_group>`. It loaded and
was considered by the engine (`wazuh-logtest` showed "Trying rule: 100100")
but never fired, even on 40+ live failures. The stock rules use
`<if_matched_sid>`; switching to that form made both rules fire. Wazuh's
frequency engine does not accumulate reliably on `if_matched_group`.

**Validation:** `wazuh-logtest`, feeding 15 failures in one session — 100101
fired on the 13th 5760, 100100 on the 13th 5710 (frequency=12 fires on the
count after the threshold). The stock 5763/5712 fired at the 8th, confirming
the custom rules layer correctly on top.

**Follow-up:** a true low-and-slow validation (attempts spaced >120 s over
~30 min, so stock 5712/5763 stay silent while 100100/100101 fire) needs a
timed live attack; `wazuh-logtest` processes events too fast to simulate the
spacing. Worth adding a `--slow` mode to the attack script.

## 9. References
- MITRE ATT&CK: T1110, T1110.001, T1021.004
- Wazuh ruleset: 0095-sshd_rules.xml (5710, 5712, 5760, 5763), pam rules (5503, 5551, 2502)
- Attack script: `scripts/attacks/t1110-ssh-bruteforce.sh`
- Triage tool: `scripts/wazuh-alerts.py`
