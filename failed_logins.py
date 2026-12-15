#!/usr/bin/env python3
"""Flag source IPs with many failed SSH logins in an auth log.

Exit codes: 0 = nothing flagged, 1 = runtime error, 2 = bad usage, 3 = IPs flagged.
"""
import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

PREFIX = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) \S+ "
    r"sshd(?:-session)?\[\d+\]: (?P<msg>.*)$"
)
FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


def parse_line(line, year):
    """Return an event dict for a failed/accepted SSH login line, else None."""
    prefix = PREFIX.match(line.rstrip("\n"))
    if not prefix:
        return None
    for kind, pattern in (("failed", FAILED), ("accepted", ACCEPTED)):
        match = pattern.match(prefix["msg"])
        if not match:
            continue
        try:
            ipaddress.ip_address(match["ip"])
            when = datetime.strptime(
                f"{year} {prefix['month']} {prefix['day']} {prefix['time']}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            return None
        return {"kind": kind, "time": when, "user": match["user"], "ip": match["ip"]}
    return None


def read_events(path, year):
    """Yield parsed events from a log file, skipping lines that don't match."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            event = parse_line(line, year)
            if event:
                yield event


def max_in_window(times, window):
    """Largest number of sorted timestamps that fit inside any span of `window`."""
    best = 0
    start = 0
    for end, moment in enumerate(times):
        while moment - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyse(events, threshold, window_minutes, ignore=()):
    """Return a list of flagged IPs, most failures first."""
    failures = defaultdict(list)
    accepted = defaultdict(list)
    for event in events:
        if event["ip"] in ignore:
            continue
        bucket = failures if event["kind"] == "failed" else accepted
        bucket[event["ip"]].append(event)

    window = timedelta(minutes=window_minutes)
    flagged = []
    for ip, fails in failures.items():
        fails.sort(key=lambda e: e["time"])
        times = [e["time"] for e in fails]
        peak = max_in_window(times, window)
        if peak < threshold:
            continue
        succeeded = any(e["time"] >= times[0] for e in accepted.get(ip, []))
        flagged.append({
            "ip": ip,
            "failures": len(fails),
            "peak_in_window": peak,
            "users": sorted({e["user"] for e in fails}),
            "first_seen": times[0].isoformat(),
            "last_seen": times[-1].isoformat(),
            "login_succeeded_after_failures": succeeded,
        })
    flagged.sort(key=lambda item: item["failures"], reverse=True)
    return flagged


def format_table(flagged, threshold, window_minutes):
    lines = [f"Flagged IPs (>= {threshold} failures within {window_minutes} min):"]
    lines.append(f"{'IP':<18}{'FAILS':>6}{'PEAK':>6}  {'USERS':<30}NOTE")
    for item in flagged:
        users = ", ".join(item["users"])
        note = "LOGIN SUCCEEDED AFTER FAILURES" if item["login_succeeded_after_failures"] else ""
        lines.append(f"{item['ip']:<18}{item['failures']:>6}{item['peak_in_window']:>6}  {users:<30}{note}")
    return "\n".join(lines)


def positive_int(text):
    value = int(text)                       # a ValueError here becomes a clean argparse error
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        description="Flag IPs with many failed SSH logins in an auth log.",
        epilog="Exit codes: 0 nothing flagged, 1 error, 2 bad usage, 3 IPs flagged.",
    )
    parser.add_argument("logfile", help="path to an auth log or exported journal")
    parser.add_argument("-t", "--threshold", type=positive_int, default=5,
                        help="failures within the window needed to flag an IP (default: 5)")
    parser.add_argument("-w", "--window", type=positive_int, default=10,
                        help="window length in minutes (default: 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year to assume, since syslog lines have none (default: current year)")
    parser.add_argument("--ignore", nargs="*", default=[], metavar="IP",
                        help="IP addresses to skip, e.g. your admin workstation")
    parser.add_argument("--json", dest="json_out", metavar="FILE",
                        help="also write a JSON report to FILE")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        events = list(read_events(args.logfile, args.year))
    except FileNotFoundError:
        sys.exit(f"error: file not found: {args.logfile}")
    except PermissionError:
        sys.exit(f"error: no permission to read {args.logfile} (export the log to a file first)")

    flagged = analyse(events, args.threshold, args.window, set(args.ignore))

    if flagged:
        print(format_table(flagged, args.threshold, args.window))
    else:
        print(f"No IP reached {args.threshold} failures within {args.window} minutes "
              f"({len(events)} login events checked).")

    if args.json_out:
        report = {
            "log_file": args.logfile,
            "threshold": args.threshold,
            "window_minutes": args.window,
            "year_assumed": args.year,
            "flagged": flagged,
        }
        try:
            with open(args.json_out, "w", encoding="utf-8") as out:
                json.dump(report, out, indent=2)
        except OSError as e:
            sys.exit(f"error: cannot write {args.json_out}: {e}")
        print(f"\nJSON report written to {args.json_out}")

    return 3 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
