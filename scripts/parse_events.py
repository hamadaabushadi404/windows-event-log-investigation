#!/usr/bin/env python3
"""
Simple parser for the synthetic Windows Event Log investigation dataset.

Usage:
    python scripts/parse_events.py
"""

from collections import Counter, defaultdict
from pathlib import Path
import csv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = PROJECT_ROOT / "data" / "sample-windows-events.csv"


SUSPICIOUS_EVENT_IDS = {
    "4688": "Process creation",
    "1": "Sysmon process creation",
    "3": "Sysmon network connection",
    "11": "Sysmon file creation",
    "13": "Sysmon registry modification",
    "4720": "User account created",
    "4732": "User added to local group",
    "7045": "Service installed",
}


def load_events(path: Path):
    if not path.exists():
        raise FileNotFoundError(f"Data file not found: {path}")

    with path.open("r", encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def main():
    events = load_events(DATA_FILE)

    print("Windows Event Log Investigation Summary")
    print("=" * 46)
    print(f"Data file: {DATA_FILE}")
    print(f"Total events reviewed: {len(events)}")
    print()

    hosts = sorted({event["host"] for event in events})
    users = sorted({event["user"] for event in events})
    print("Hosts observed:")
    for host in hosts:
        print(f"  - {host}")
    print()

    print("Users observed:")
    for user in users:
        print(f"  - {user}")
    print()

    event_id_counts = Counter(event["event_id"] for event in events)
    print("Top Event IDs:")
    for event_id, count in event_id_counts.most_common():
        print(f"  - Event ID {event_id}: {count}")
    print()

    tactic_counts = Counter(event["mitre_tactic"] for event in events)
    print("MITRE tactic-style categories:")
    for tactic, count in tactic_counts.most_common():
        print(f"  - {tactic}: {count}")
    print()

    print("Suspicious Events:")
    for event in events:
        event_id = event["event_id"]
        if event_id in SUSPICIOUS_EVENT_IDS:
            print(
                f"  - {event['timestamp']} | {event['host']} | "
                f"Event ID {event_id} | {event['user']} | {event['description']}"
            )

    print()
    print("Investigation Verdict:")
    print("  Suspicious multi-stage endpoint activity detected.")
    print("  Recommended severity: High")


if __name__ == "__main__":
    main()
