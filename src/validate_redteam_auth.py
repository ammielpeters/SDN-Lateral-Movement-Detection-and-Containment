import gzip
import csv
from pathlib import Path
from collections import defaultdict

REDTEAM_FILE = "data/raw/redteam.txt.gz"
AUTH_FILE = "data/raw/auth.txt.gz"
OUTPUT_FILE = "results/tables/redteam_auth_validation.csv"
WINDOW = 300

# Load only red-team events in our existing flow-analysis window.
events = []

with gzip.open(REDTEAM_FILE, "rt") as f:
    for row in csv.reader(f):
        if len(row) < 4:
            continue
        try:
            ts = int(row[0])
        except ValueError:
            continue

        if 140000 <= ts <= 180000:
            events.append({
                "timestamp": ts,
                "user": row[1],
                "src": row[2],
                "dst": row[3],
            })

# Index events by source/destination pair.
pair_index = defaultdict(list)

for i, event in enumerate(events):
    pair_index[(event["src"], event["dst"])].append(i)
    pair_index[(event["dst"], event["src"])].append(i)

matches = defaultdict(list)

print(f"Checking {len(events)} events in the selected time window...")

with gzip.open(AUTH_FILE, "rt") as f:
    reader = csv.reader(f)

    for row in reader:
        if len(row) != 9:
            continue

        try:
            ts = int(row[0])
        except ValueError:
            continue

        # Only inspect records near the selected event timestamps.
        if ts < 139700 or ts > 180300:
            continue

        src_computer = row[3]
        dst_computer = row[4]

        for i in pair_index.get((src_computer, dst_computer), []):
            event = events[i]
            delta = ts - event["timestamp"]

            if abs(delta) <= WINDOW:
                matches[i].append({
                    "auth_timestamp": ts,
                    "auth_src": src_computer,
                    "auth_dst": dst_computer,
                    "auth_action": row[7],
                    "auth_result": row[8],
                    "auth_type": row[5],
                    "logon_type": row[6],
                    "delta": delta,
                })

out = []

for i, event in enumerate(events):
    found = matches[i]
    print(
        f"Event {event['timestamp']} "
        f"{event['src']} -> {event['dst']}: "
        f"{len(found)} matching records"
    )

    if not found:
        out.append({
            "event_timestamp": event["timestamp"],
            "user": event["user"],
            "redteam_src": event["src"],
            "redteam_dst": event["dst"],
            "auth_timestamp": "",
            "auth_src": "",
            "auth_dst": "",
            "auth_action": "",
            "auth_result": "",
            "auth_type": "",
            "logon_type": "",
            "delta": "",
        })
    else:
        for match in found:
            out.append({
                "event_timestamp": event["timestamp"],
                "user": event["user"],
                "redteam_src": event["src"],
                "redteam_dst": event["dst"],
                **match,
            })

Path(OUTPUT_FILE).parent.mkdir(parents=True, exist_ok=True)

fields = [
    "event_timestamp", "user", "redteam_src", "redteam_dst",
    "auth_timestamp", "auth_src", "auth_dst", "auth_action",
    "auth_result", "auth_type", "logon_type", "delta"
]

with open(OUTPUT_FILE, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(out)

print(f"\nSaved results to {OUTPUT_FILE}")
