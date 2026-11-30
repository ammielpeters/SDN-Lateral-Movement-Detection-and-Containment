import pandas as pd

INPUT_FILE = "data/processed/flows_attack_window.csv"
OUTPUT_FILE = "results/tables/temporal_activity_candidates.csv"

# Read only the columns needed for this analysis.
df = pd.read_csv(
    INPUT_FILE,
    usecols=["timestamp", "src_computer", "dst_computer"]
)

# Analyze each source host in five-minute windows.
# The dataset timestamp is assumed to be measured in seconds.
df["time_window"] = (df["timestamp"] // 300) * 300

activity = (
    df.groupby(["time_window", "src_computer"])
    .agg(
        flow_count=("dst_computer", "size"),
        unique_destinations=("dst_computer", "nunique")
    )
    .reset_index()
)

# Rank activity by the number of distinct destinations.
activity = activity.sort_values(
    ["unique_destinations", "flow_count"],
    ascending=False
)

activity.to_csv(OUTPUT_FILE, index=False)

print("Temporal activity analysis completed.")
print("Five-minute windows analyzed:", activity["time_window"].nunique())
print("Host-window records:", len(activity))
print("\nTop 20 host-window records:")
print(activity.head(20).to_string(index=False))
print(f"\nSaved results to: {OUTPUT_FILE}")
