import pandas as pd
from pathlib import Path

INPUT_FILE = "data/raw/flows.txt.gz"
OUTPUT_FILE = Path("data/processed/flows_attack_window.csv")

COLUMNS = [
    "timestamp",
    "duration",
    "src_computer",
    "src_port",
    "dst_computer",
    "dst_port",
    "protocol",
    "packets",
    "bytes"
]

START_TIME = 140000
END_TIME = 180000
CHUNK_SIZE = 500000

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

first_chunk = True
total_rows = 0

print(f"Extracting flows from timestamp {START_TIME} to {END_TIME}...")

for chunk in pd.read_csv(
    INPUT_FILE,
    compression="gzip",
    header=None,
    names=COLUMNS,
    chunksize=CHUNK_SIZE
):
    # The flow file is chronological, so once we pass END_TIME
    # we can stop reading.
    if chunk["timestamp"].min() > END_TIME:
        break

    filtered = chunk[
        (chunk["timestamp"] >= START_TIME) &
        (chunk["timestamp"] <= END_TIME)
    ]

    if not filtered.empty:
        filtered = filtered[
            filtered["src_computer"] != filtered["dst_computer"]
        ]

        filtered.to_csv(
            OUTPUT_FILE,
            mode="w" if first_chunk else "a",
            header=first_chunk,
            index=False
        )

        total_rows += len(filtered)
        first_chunk = False

print(f"Extracted {total_rows:,} flows")
print(f"Saved to: {OUTPUT_FILE}")
