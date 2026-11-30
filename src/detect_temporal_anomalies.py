import pandas as pd

INPUT_FILE = "results/tables/temporal_activity_candidates.csv"
OUTPUT_FILE = "results/tables/temporal_anomalies.csv"

df = pd.read_csv(INPUT_FILE)

# Establish a baseline for each host across observed windows.
baseline = (
    df.groupby("src_computer")["unique_destinations"]
    .agg(["mean", "std"])
    .rename(columns={
        "mean": "baseline_mean",
        "std": "baseline_std"
    })
)

df = df.join(baseline, on="src_computer")

# Avoid division by zero for hosts with no variation.
df["baseline_std"] = df["baseline_std"].fillna(0)

df["anomaly_score"] = (
    (df["unique_destinations"] - df["baseline_mean"])
    / df["baseline_std"].replace(0, float("nan"))
)

# Flag observations at least 3 standard deviations above baseline.
anomalies = df[
    (df["baseline_std"] > 0)
    & (df["anomaly_score"] >= 3)
].copy()

anomalies = anomalies.sort_values(
    "anomaly_score", ascending=False
)

anomalies.to_csv(OUTPUT_FILE, index=False)

print("Host-window records analyzed:", len(df))
print("Temporal anomalies flagged:", len(anomalies))
print("\nTop 20 temporal anomalies:")
print(anomalies.head(20).to_string(index=False))
print(f"\nSaved results to: {OUTPUT_FILE}")
