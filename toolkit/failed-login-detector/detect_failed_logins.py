#!/usr/bin/env python3
"""Failed login detector: finds likely password attacks in login logs.

Reads Linux SSH logs (auth.log) and Windows login events (exported to CSV),
then reports three warning signs:

  BRUTE FORCE             many failed logins from one address in a short time
  PASSWORD SPRAY          one address failing on many different usernames
  LOGIN AFTER FAILURES    a login that worked right after many failures

It only reads files. It does not block anyone or change any setting.
"""

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

# ---------------------------------------------------------------------------
# Data: every log format is turned into the same simple LoginEvent
# ---------------------------------------------------------------------------


@dataclass
class LoginEvent:
    time: datetime
    source: str  # the address the login came from
    user: str
    success: bool


@dataclass
class Alert:
    severity: str  # HIGH or MEDIUM
    rule: str
    source: str
    first_seen: datetime
    last_seen: datetime
    detail: str


class LogError(Exception):
    """The log file cannot be used. The message is shown to the user."""


# ---------------------------------------------------------------------------
# Step 1: read the logs
# ---------------------------------------------------------------------------

# Example: "Dec 28 09:14:02 server sshd[812]: <message>"
# Newer Linux versions write the time as "2026-12-28T09:14:02.123456+08:00".
SSH_LINE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)"
    r" \S+ sshd(?:-session)?\[\d+\]: (?P<message>.*)$"
)

# An attacker chooses the username, so it can contain fake text such as
# "root from 10.0.0.1 port 22". The user part is greedy (.*), which means the
# LAST "from ... port ..." is used. That one is written by the server.
SSH_LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<source>\S+) port \d+(?: ssh2(?:: .*)?)?$"
)

# Linux shortens identical lines to "message repeated 3 times: [ ... ]"
SSH_REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")

WINDOWS_COLUMNS = ("TimeCreated", "EventId", "User", "SourceIP")
WINDOWS_FAILED = "4625"
WINDOWS_SUCCESS = "4624"


def clean_source(source):
    """Make '::ffff:192.0.2.1' and '192.0.2.1' count as the same address."""
    return source.strip().lower().removeprefix("::ffff:")


def parse_time(text, now):
    """Turn a log time into a datetime (local time, as written in the log)."""
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    # The old Linux format has no year. Use this year, unless that would put
    # the event in the future (a December log read in January).
    for year in (now.year, now.year - 1):
        try:
            time = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:  # for example 29 February in a normal year
            continue
        if time <= now + timedelta(days=1):
            return time
    raise ValueError(f"cannot read time: {text}")


def read_ssh_log(lines, now=None):
    """Read lines of a Linux auth.log and return a list of LoginEvent."""
    now = now or datetime.now()
    events = []
    for line in lines:
        line_match = SSH_LINE.match(line.rstrip("\r\n"))
        if not line_match:
            continue
        message, count = line_match["message"], 1
        repeated = SSH_REPEATED.match(message)
        if repeated:
            count, message = int(repeated[1]), repeated[2]

        login = SSH_LOGIN.match(message)
        if not login:
            continue
        success = login["result"] == "Accepted"
        # SSH programs often try several keys before the right one, so a
        # failed key is normal. Only failed passwords are counted.
        if not success and not login["method"].startswith(("password", "keyboard")):
            continue
        try:
            time = parse_time(line_match["time"], now)
        except ValueError:
            continue
        event = LoginEvent(time, clean_source(login["source"]), login["user"], success)
        events.extend([event] * count)
    return events


def read_windows_csv(lines):
    """Read the CSV made by Export-LoginEvents.ps1 and return LoginEvents."""
    reader = csv.DictReader(lines)
    missing = [c for c in WINDOWS_COLUMNS if c not in (reader.fieldnames or [])]
    if missing:
        raise LogError(f"missing CSV column(s): {', '.join(missing)}")

    events = []
    for row in reader:
        event_id = (row["EventId"] or "").strip()
        source = clean_source(row["SourceIP"] or "")
        user = (row["User"] or "").strip()
        if event_id not in (WINDOWS_FAILED, WINDOWS_SUCCESS):
            continue
        # "-" means Windows did not record an address (mostly its own
        # services). Names ending in $ are computer accounts, not people.
        if source in ("", "-") or user.endswith("$"):
            continue
        try:
            time = datetime.fromisoformat((row["TimeCreated"] or "").strip())
        except ValueError:
            continue
        events.append(
            LoginEvent(time.replace(tzinfo=None), source, user, event_id == WINDOWS_SUCCESS)
        )
    return events


def read_file(path):
    """Read one log file. A .csv file is Windows; anything else is Linux SSH."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as file:
            if path.lower().endswith(".csv"):
                return read_windows_csv(file)
            return read_ssh_log(file)
    except (OSError, csv.Error) as error:
        raise LogError(str(error)) from error


# ---------------------------------------------------------------------------
# Step 2: look for attacks
# ---------------------------------------------------------------------------


def find_attacks(events, max_failures=5, max_users=5, window=timedelta(minutes=10)):
    """Return a list of Alerts, most serious first."""
    by_source = defaultdict(list)
    for event in sorted(events, key=lambda e: e.time):
        by_source[event.source].append(event)

    alerts = []
    for source, source_events in by_source.items():
        recent = []  # failures inside the time window
        brute_force = []  # every failure that was part of a burst
        most_failures = 0
        spray_users = set()
        spray_times = []
        break_ins = {}  # user -> (time, failures before the login)

        for event in source_events:
            # Sliding window: forget failures that are now too old.
            recent = [f for f in recent if event.time - f.time <= window]

            if event.success:
                if len(recent) >= max_failures and event.user not in break_ins:
                    break_ins[event.user] = (event.time, recent[0].time, len(recent))
                continue

            recent.append(event)
            if len(recent) >= max_failures:
                brute_force += [recent[0].time, event.time]
                most_failures = max(most_failures, len(recent))
            users = {f.user.lower() for f in recent}
            if len(users) >= max_users:
                spray_users |= users
                spray_times += [recent[0].time, event.time]

        minutes = f"{window.total_seconds() / 60:g} minutes"
        for user, (time, first, count) in break_ins.items():
            alerts.append(Alert(
                "HIGH", "LOGIN AFTER FAILURES", source, first, time,
                f"'{user}' logged in after {count} failed logins from this address",
            ))
        if spray_users:
            alerts.append(Alert(
                "MEDIUM", "PASSWORD SPRAY", source, min(spray_times), max(spray_times),
                f"{len(spray_users)} different usernames tried",
            ))
        if brute_force:
            alerts.append(Alert(
                "MEDIUM", "BRUTE FORCE", source, min(brute_force), max(brute_force),
                f"up to {most_failures} failed logins within {minutes}",
            ))

    alerts.sort(key=lambda a: (a.severity != "HIGH", a.first_seen))
    return alerts


# ---------------------------------------------------------------------------
# Step 3: show the result
# ---------------------------------------------------------------------------


def safe(text):
    """Replace control characters, so a hostile username in the log cannot
    send commands to the terminal of the person reading the report."""
    return "".join(c if c.isprintable() else "?" for c in text)


def print_report(events, alerts):
    failed = sum(not e.success for e in events)
    print(f"Login events read: {len(events)} ({failed} failed, {len(events) - failed} successful)")
    if not alerts:
        print("No attack patterns found.")
        return
    print(f"Alerts: {len(alerts)}")
    for alert in alerts:
        print()
        print(f"[{alert.severity}] {alert.rule} from {safe(alert.source)}")
        print(f"  {safe(alert.detail)}")
        print(f"  {alert.first_seen:%Y-%m-%d %H:%M:%S} to {alert.last_seen:%Y-%m-%d %H:%M:%S}")


def positive(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find likely password attacks in login logs.")
    parser.add_argument("logs", nargs="+", help="auth.log file, or Windows events as .csv")
    parser.add_argument("--failures", type=positive, default=5,
                        help="failed logins from one address before an alert (default 5)")
    parser.add_argument("--users", type=positive, default=5,
                        help="different usernames from one address before an alert (default 5)")
    parser.add_argument("--minutes", type=positive, default=10,
                        help="time window in minutes (default 10)")
    parser.add_argument("--json", action="store_true", help="print alerts as JSON")
    args = parser.parse_args(argv)

    events = []
    for path in args.logs:
        try:
            found = read_file(path)
        except LogError as error:
            print(f"Error: {path}: {error}", file=sys.stderr)
            return 2
        # Never say "all clear" about a file that could not be understood.
        if not found:
            print(f"Error: {path}: no login events found. Is this the right file?", file=sys.stderr)
            return 2
        events += found

    alerts = find_attacks(events, args.failures, args.users, timedelta(minutes=args.minutes))
    if args.json:
        print(json.dumps([vars(a) for a in alerts], indent=2, default=datetime.isoformat))
    else:
        print_report(events, alerts)
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
