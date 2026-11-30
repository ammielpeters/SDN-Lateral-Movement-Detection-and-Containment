from collections import defaultdict
from pathlib import Path
import pandas as pd

INPUT = Path("data/processed/flows_attack_window.csv")
OUTPUT = Path("results/tables/host_interaction_edges.csv")
CHUNK_SIZE = 200_000

required = {
    "timestamp", "src_computer", "dst_computer",
    "packets", "bytes"
}

# Each directed edge stores aggregate communication statistics.
edges = defaultdict(lambda: {
    "flow_count": 0,
    "total_packets": 0,
    "total_bytes": 0,
    "first_timestamp": None,
    "last_timestamp": None,
})

rows_processed = 0

for chunk in pd.read_csv(INPUT, chunksize=CHUNK_SIZE):
    missing = required - set(chunk.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")

    chunk = chunk.dropna(subset=list(required))

    for (src, dst), group in chunk.groupby(
        ["src_computer", "dst_computer"], sort=False
    ):
        key = (str(src), str(dst))
        stats = edges[key]

        stats["flow_count"] += len(group)
        stats["total_packets"] += int(group["packets"].sum())
        stats["total_bytes"] += int(group["bytes"].sum())

        first = int(group["timestamp"].min())
        last = int(group["timestamp"].max())

        if stats["first_timestamp"] is None:
            stats["first_timestamp"] = first
            stats["last_timestamp"] = last
        else:
            stats["first_timestamp"] = min(
                stats["first_timestamp"], first
            )
            stats["last_timestamp"] = max(
                stats["last_timestamp"], last
            )

    rows_processed += len(chunk)
    print(f"Processed {rows_processed:,} flow records")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

records = [
    {
        "src_computer": src,
        "dst_computer": dst,
        **stats,
    }
    for (src, dst), stats in edges.items()
]

result = pd.DataFrame(records)
result = result.sort_values(
    ["src_computer", "dst_computer"]
).reset_index(drop=True)

result.to_csv(OUTPUT, index=False)

print("\n===== HOST-INTERACTION GRAPH SUMMARY =====")
print("Input flow records processed:", f"{rows_processed:,}")
print("Unique hosts:", len(
    set(result["src_computer"]) | set(result["dst_computer"])
))
print("Directed edges:", f"{len(result):,}")
print("Output:", OUTPUT)
print("\nTop 10 edges by flow count:")
print(
    result.nlargest(10, "flow_count")[
        ["src_computer", "dst_computer", "flow_count",
         "total_packets", "total_bytes"]
    ].to_string(index=False)
)
