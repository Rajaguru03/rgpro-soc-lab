#!/usr/bin/env python3
"""Terminal alert viewer for a Wazuh manager with no dashboard.

Reads Wazuh's alerts.json (one JSON alert per line), filters it and
pretty-prints it, or summarises it. Standard library only, so it runs on
the manager VM's stock Python 3.

Examples (alerts.json is root-only, so run with sudo):
  sudo ./wazuh-alerts.py                        # last 20 alerts
  sudo ./wazuh-alerts.py -l 7 --since 1h        # level >= 7 in the last hour
  sudo ./wazuh-alerts.py --mitre T1110          # brute force (matches T1110.xxx too)
  sudo ./wazuh-alerts.py --srcip 192.168.64.8   # everything from the attacker VM
  sudo ./wazuh-alerts.py --summary --since 24h  # counts by rule / technique / source IP
  sudo ./wazuh-alerts.py -f -l 5                # follow live, like tail -f
  sudo ./wazuh-alerts.py -n 0 --rule 5710 --raw # every matching alert as raw JSON
"""
import argparse
import gzip
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

DEFAULT_PATH = "/var/ossec/logs/alerts/alerts.json"

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def color(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


def level_color(level):
    # Wazuh levels: 0-15. Rough bands match Wazuh's own severity buckets.
    if level >= 12:
        return "1;31"  # bold red - critical
    if level >= 7:
        return "33"  # yellow - medium/high
    if level >= 4:
        return "36"  # cyan - low
    return "2"  # dim - informational


# --- parsing --------------------------------------------------------------

def open_any(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def parse_line(line):
    line = line.strip()
    if not line:
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None  # half-written last line or a corrupt record


def read_alerts(paths):
    bad = 0
    for path in paths:
        with open_any(path) as f:
            for line in f:
                alert = parse_line(line)
                if alert is None:
                    bad += line.strip() != ""
                    continue
                yield alert
    if bad:
        print(color(f"(skipped {bad} unparseable line(s))", "2"), file=sys.stderr)


def parse_ts(alert):
    # e.g. "2026-10-18T16:36:39.650+0000"
    ts = alert.get("timestamp", "")
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        return None


def parse_since(value):
    m = re.fullmatch(r"(\d+)([smhd])", value)
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 30m, 2h, 1d")
    n, unit = int(m.group(1)), m.group(2)
    seconds = n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


def get(alert, dotted, default=None):
    cur = alert
    for key in dotted.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def srcip(alert):
    return get(alert, "data.srcip") or get(alert, "data.src_ip")


def user(alert):
    return get(alert, "data.dstuser") or get(alert, "data.srcuser") or get(alert, "data.user")


def mitre_ids(alert):
    return get(alert, "rule.mitre.id", []) or []


# --- filtering ------------------------------------------------------------

def matches(alert, args):
    rule = alert.get("rule", {})
    if int(rule.get("level", 0)) < args.min_level:
        return False
    if args.rule and str(rule.get("id")) not in args.rule:
        return False
    if args.mitre:
        ids = [i.upper() for i in mitre_ids(alert)]
        # T1110 also matches sub-techniques like T1110.001
        if not any(i == m or i.startswith(m + ".") for m in args.mitre for i in ids):
            return False
    if args.group and not set(args.group) & set(rule.get("groups", [])):
        return False
    if args.agent and args.agent not in (get(alert, "agent.name"), get(alert, "agent.id")):
        return False
    if args.srcip and srcip(alert) != args.srcip:
        return False
    if args.since:
        ts = parse_ts(alert)
        if ts is None or ts < args.since:
            return False
    if args.grep and not args.grep.search(json.dumps(alert)):
        return False
    return True


# --- output ---------------------------------------------------------------

def format_alert(alert):
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    ts = parse_ts(alert)
    when = ts.astimezone().strftime("%Y-%m-%d %H:%M:%S") if ts else alert.get("timestamp", "?")

    head = " ".join([
        color(when, "2"),
        color(f"L{level:<2}", level_color(level)),
        color(f"rule {rule.get('id', '?'):>6}", "2"),
        rule.get("description", ""),
    ])
    details = [f"agent={get(alert, 'agent.name', '?')}"]
    if srcip(alert):
        details.append(f"src={color(srcip(alert), '35')}")
    if user(alert):
        details.append(f"user={user(alert)}")
    if mitre_ids(alert):
        techniques = get(alert, "rule.mitre.technique", []) or []
        tags = [f"{i} {t}" if t else i for i, t in zip(mitre_ids(alert), techniques + [""] * 9)]
        details.append("mitre=" + color(", ".join(tags), "32"))
    if rule.get("firedtimes", 1) > 1:
        details.append(f"fired={rule['firedtimes']}x")
    lines = [head, "    " + "  ".join(details)]
    if alert.get("full_log"):
        log = alert["full_log"].replace("\n", " ")
        lines.append("    " + color(log[:200] + ("..." if len(log) > 200 else ""), "2"))
    return "\n".join(lines)


def print_alert(alert, raw):
    print(json.dumps(alert) if raw else format_alert(alert), flush=True)


def print_summary(alerts):
    if not alerts:
        print("No matching alerts.")
        return
    times = [t for t in map(parse_ts, alerts) if t]
    print(color(f"{len(alerts)} alerts", "1"), end="")
    if times:
        fmt = "%Y-%m-%d %H:%M"
        print(f"  ({min(times).astimezone().strftime(fmt)} -> {max(times).astimezone().strftime(fmt)})", end="")
    print()

    def table(title, counter, top=10):
        print("\n" + color(title, "1"))
        for key, n in counter.most_common(top):
            print(f"  {n:>6}  {key}")

    levels = Counter(int(get(a, "rule.level", 0)) for a in alerts)
    print("\n" + color("By level", "1"))
    for lvl in sorted(levels, reverse=True):
        print(f"  {levels[lvl]:>6}  " + color(f"L{lvl}", level_color(lvl)))

    # Group by rule ID only: some rules (e.g. 19007, one per failed CIS
    # check) use a different description every time they fire.
    rule_counts = Counter(get(a, "rule.id") for a in alerts)
    descriptions = {}
    for a in alerts:
        descriptions.setdefault(get(a, "rule.id"), set()).add(get(a, "rule.description"))
    rule_labels = Counter()
    for rid, n in rule_counts.items():
        descs = descriptions[rid]
        label = f"{rid}  {next(iter(descs))}"
        if len(descs) > 1:
            label += color(f"  (+{len(descs) - 1} similar)", "2")
        rule_labels[label] = n
    table("Top rules", rule_labels)

    names = {}
    for a in alerts:
        for i, t in zip(mitre_ids(a), get(a, "rule.mitre.technique", []) or []):
            names[i] = t
    techniques = Counter(i for a in alerts for i in mitre_ids(a))
    if techniques:
        table("MITRE ATT&CK techniques", Counter({f"{i}  {names.get(i, '')}": n for i, n in techniques.items()}))

    ips = Counter(srcip(a) for a in alerts if srcip(a))
    if ips:
        table("Source IPs", ips)
    agents = Counter(get(a, "agent.name", "?") for a in alerts)
    if len(agents) > 1:
        table("Agents", agents)


def follow(path, args):
    """Print new matching alerts as they are appended; survives log rotation."""
    f = open_any(path)
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    buf = ""
    try:
        while True:
            chunk = f.readline()
            if chunk:
                buf += chunk
                if not buf.endswith("\n"):
                    continue  # partial line, wait for the rest
                alert = parse_line(buf)
                buf = ""
                if alert and matches(alert, args):
                    print_alert(alert, args.raw)
                continue
            time.sleep(0.5)
            try:
                if os.stat(path).st_ino != inode:  # Wazuh rotated the file
                    f.close()
                    f = open_any(path)
                    inode = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                pass
    except KeyboardInterrupt:
        pass
    finally:
        f.close()


def main():
    p = argparse.ArgumentParser(
        description="View and filter Wazuh alerts.json in the terminal.",
        epilog="Older days are in /var/ossec/logs/alerts/YYYY/Mon/*.json.gz and can be passed as files.",
    )
    p.add_argument("files", nargs="*", default=[DEFAULT_PATH], help=f"alert files (default: {DEFAULT_PATH}); .gz ok")
    p.add_argument("-l", "--min-level", type=int, default=0, help="only alerts at or above this rule level")
    p.add_argument("-r", "--rule", action="append", help="rule ID (repeatable)")
    p.add_argument("-m", "--mitre", action="append", type=str.upper, help="MITRE technique ID, e.g. T1110 (repeatable)")
    p.add_argument("-g", "--group", action="append", help="rule group, e.g. authentication_failed (repeatable)")
    p.add_argument("-a", "--agent", help="agent name or ID")
    p.add_argument("-s", "--srcip", help="source IP")
    p.add_argument("--since", type=parse_since, help="only alerts newer than this, e.g. 30m, 2h, 1d")
    p.add_argument("--grep", type=lambda s: re.compile(s, re.I), help="case-insensitive regex over the whole alert")
    p.add_argument("-n", "--last", type=int, default=20, help="show the last N matches (0 = all; default 20)")
    p.add_argument("--summary", action="store_true", help="counts by level, rule, technique and source IP")
    p.add_argument("--raw", action="store_true", help="print matching alerts as raw JSON lines")
    p.add_argument("-f", "--follow", action="store_true", help="keep watching for new alerts")
    args = p.parse_args()

    for path in args.files:
        if not os.access(path, os.R_OK):
            hint = " (try sudo)" if os.path.exists(path) else ""
            sys.exit(f"cannot read {path}{hint}")

    if args.follow:
        if len(args.files) != 1:
            sys.exit("--follow takes a single file")
        print(color(f"Following {args.files[0]} (Ctrl+C to stop)...", "2"), file=sys.stderr)
        follow(args.files[0], args)
        return

    selected = [a for a in read_alerts(args.files) if matches(a, args)]
    if args.summary:
        print_summary(selected)
        return
    if args.last:
        selected = selected[-args.last:]
    for alert in selected:
        print_alert(alert, args.raw)
    if not selected:
        print("No matching alerts.", file=sys.stderr)


if __name__ == "__main__":
    main()
