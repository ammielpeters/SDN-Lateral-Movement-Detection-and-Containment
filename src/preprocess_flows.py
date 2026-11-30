import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/raw/flows.txt.gz")
OUTPUT_FILE = Path("data/processed/flows_sample.csv")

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

print("Loading sample of LANL network flows...")

df = pd.read_csv(
    INPUT_FILE,
    compression="gzip",
    header=None,
    names=COLUMNS,
    nrows=1_000_000
)

print(f"Loaded {len(df):,} flows")

# Basic cleaning
df = df.dropna()

# Remove self-communication
df = df[df["src_computer"] != df["dst_computer"]]

# Sort chronologically
df = df.sort_values("timestamp")

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

df.to_csv(OUTPUT_FILE, index=False)

print(f"Saved {len(df):,} cleaned flows")
print(f"Output: {OUTPUT_FILE}")
print("\nDataset preview:")
print(df.head())

print("\nUnique source computers:", df["src_computer"].nunique())
print("Unique destination computers:", df["dst_computer"].nunique())
