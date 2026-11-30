# Incident Report — Command & Scripting Interpreter (MITRE ATT&CK T1059)

| | |
|---|---|
| **Report ID** | RGPRO-IR-003 |
| **Technique** | [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) (sub: T1059.004 Unix Shell) |
| **Tactic** | Execution |
| **Date/time (UTC)** | 2026-10-26 16:48 |
| **Severity** | High — reverse-shell tooling executed (lab simulation, no shell exposed) |
| **Status** | Closed — simulated, detection built after overcoming a Wazuh matching limitation |
| **Analyst** | rajaguru |

## 1. Summary

A simulated post-compromise reverse shell was launched on the Wazuh manager
using classic Unix tooling (`mkfifo` + `nc`). Building the detection surfaced
a real limitation in this Wazuh build — rules cannot match the *arguments* of
an audited command — so the detection was **pivoted** to match the *tooling
itself* (`audit.exe`), which caught both tools at level 12.

## 2. Environment

| Role | Host | IP | Notes |
|---|---|---|---|
| Target / SIEM | `wazuh-manager` (Ubuntu 22.04 x86_64) | 192.168.64.9 | Wazuh 4.14.9, agent id 000 |

**Telemetry:** auditd `execve` rule (`/etc/audit/rules.d/rgpro.rules`):
```
-a always,exit -F arch=b64 -S execve -F auid>=1000 -k rgpro_user_exec
```
This records every command run by a real (interactive, `auid>=1000`) user.

## 3. Attack detail

Script: `scripts/attacks/t1059-command-abuse.sh`, run on the manager to
simulate an intruder spawning a reverse shell. Harmless by design: every
connection targets a **closed** local port (`127.0.0.1:9`) under `timeout`,
so no shell is ever exposed.

| Step | Pattern | Tooling |
|---|---|---|
| 1 | FIFO reverse shell: `mkfifo … \| /bin/sh -i \| nc 127.0.0.1 9` | `mkfifo`, `nc` |
| 2 | `socat tcp-connect … exec:/bin/sh` (if installed) | `socat` |
| 3 | `ncat -e /bin/sh …` (if installed) | `ncat` |

## 4. Detection

| Rule | Level | Count | Tool (audit.exe) |
|---|---|---|---|
| 100400 | 12 | 1 | mkfifo |
| 100400 | 12 | 1 | nc (`/usr/bin/nc.openbsd`) |

**2 alerts, both T1059.004.** Sample:
```
2026-10-26 16:48 L12 rule 100400 T1059: reverse-shell / remote-exec tool executed (nc) by auid 1000. Possible reverse shell.
    agent=wazuh-manager  mitre=T1059.004 Unix Shell
    type=SYSCALL ... syscall=59 (execve) ... auid=1000 ... key="rgpro_user_exec"
```

## 5. Analysis

- Execution of `mkfifo`, `nc`, `socat`, `ncat`, `telnet` by an interactive
  user is high-signal: these are rarely run interactively on a server during
  normal operations, so this rule is low false-positive.
- The detection keys on the *tool*, not the command arguments — see §6 for
  why, and for what that does and doesn't catch.

## 6. Detection engineering — the hard part

**Goal (ideal):** alert on the *arguments* that betray a shell one-liner —
`/dev/tcp/` for a bash reverse shell, `os.system` for a python one.

**Wazuh limitation discovered:** on this build (4.14.9), rule-level matching
**cannot reach the decoded `audit.execve.a*` argument fields**, and
`<match>`/`<regex>` see only the `SYSCALL` record, not the reconstructed
command line. Verified three ways, none fired:
- `<regex>` over the event for `/dev/tcp/|os\.system`
- `<field name="audit.execve.a2">` (pattern match on the arg)
- `<field name="audit.execve.a1">-c</field>` (exact match on an arg)

A diagnostic rule keying only on `audit.key` fired 1000+ times, confirming
the events arrive and the key matches — only the per-argument matching fails.

**Pivot:** match a *flat, matchable* field instead. `audit.exe` was already
proven to work (it drives the T1003 suppression rule), so the rule matches
the executed binary's path against a list of reverse-shell / remote-exec
tools:
```xml
<field name="audit.exe" type="pcre2">/(ncat|netcat|socat|mkfifo|telnet|nc)(\.[a-z]+)?$</field>
```

**One more gotcha:** `nc` first failed to alert. Ubuntu's `/usr/bin/nc` is a
symlink and auditd logs the *resolved* path `/usr/bin/nc.openbsd`, so a
`/nc$`-anchored pattern missed it. The `(\.[a-z]+)?$` suffix fixes that and
also covers `nc.traditional`.

**Honest gap:** a pure `bash -c '… /dev/tcp/…'` or `python3 -c 'os.system(…)'`
reverse shell — whose only giveaway is in the arguments — is **not** caught
by this rule, because of the Wazuh limitation above. Closing that gap would
require a custom decoder to lift the argv into a flat, matchable field (a
good future enhancement).

## 7. Recommendations

1. **Baseline & restrict tooling** — remove `nc`/`socat`/`ncat` from
   production hosts that don't need them; execution then becomes a near-certain
   indicator.
2. **Active response** — rule 100400 is high-fidelity; pair it with a Wazuh
   active-response (kill process / isolate host).
3. **Close the argv gap** — add a custom decoder (or use Sysmon-for-Linux /
   eBPF tooling) to inspect command arguments for interpreter one-liners.

## 8. References
- MITRE ATT&CK: T1059, T1059.004
- auditd: `/etc/audit/rules.d/rgpro.rules` (key `rgpro_user_exec`); base rule 80700
- Custom rule: `detections/t1059-command-abuse.xml`
- Attack script: `scripts/attacks/t1059-command-abuse.sh`
- Triage tool: `scripts/wazuh-alerts.py`
