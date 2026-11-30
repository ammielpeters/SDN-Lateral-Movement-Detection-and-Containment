from pathlib import Path

import pandas as pd
import networkx as nx

INPUT = Path("results/tables/host_interaction_edges.csv")
OUTPUT = Path("results/tables/host_graph_node_metrics.csv")

edges = pd.read_csv(INPUT)

# Build a directed graph from the aggregated host interactions.
G = nx.from_pandas_edgelist(
    edges,
    source="src_computer",
    target="dst_computer",
    edge_attr=[
        "flow_count",
        "total_packets",
        "total_bytes",
        "first_timestamp",
        "last_timestamp",
    ],
    create_using=nx.DiGraph(),
)

# Calculate structural connectivity metrics.
in_degree = dict(G.in_degree())
out_degree = dict(G.out_degree())

node_metrics = pd.DataFrame({
    "host": list(G.nodes()),
    "in_degree": [in_degree[h] for h in G.nodes()],
    "out_degree": [out_degree[h] for h in G.nodes()],
})

node_metrics["total_degree"] = (
    node_metrics["in_degree"] + node_metrics["out_degree"]
)

node_metrics = node_metrics.sort_values(
    "total_degree", ascending=False
).reset_index(drop=True)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
node_metrics.to_csv(OUTPUT, index=False)

print("===== DIRECTED HOST GRAPH ANALYSIS =====")
print("Nodes:", G.number_of_nodes())
print("Directed edges:", G.number_of_edges())
print("Weakly connected components:", nx.number_weakly_connected_components(G))
print("Strongly connected components:", nx.number_strongly_connected_components(G))
print("\nTop 10 hosts by total degree:")
print(node_metrics.head(10).to_string(index=False))
print("\nOutput:", OUTPUT)
