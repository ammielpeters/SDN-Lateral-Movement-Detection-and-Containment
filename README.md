# SDN-Based Lateral Movement Detection & Automated Containment

A closed-loop security framework combining **multi-source telemetry correlation** (network flows + Windows authentication logs) with **Software-Defined Networking (SDN)** automated micro-segmentation via OpenFlow 1.3.

## Key Benchmarks
- **Real-World LANL Dataset Validation (`t ∈ [140000, 180000]`):** Achieves **100% recall (`1.000`)** on red-team pivot `C17693` and reduces false positives by **95.7%** compared to degree-threshold baselines (`1.000` F1-score with infrastructure authentication filtering).
- **Live SDN Emulation (Mininet + Open vSwitch + Ryu):** Detects stealthy multi-hop lateral pivots (`h4 -> h2 -> h3`) in **6.87 ms** and enforces `priority=100` OpenFlow 1.3 drop rules in **41.89 ms**, achieving **100% malicious packet drop** with **0% disruption** to benign client-server traffic (`h1 <-> h3`).

## Repository Structure
- `src/` — Detection scripts, LANL multi-source correlation pipeline, live Mininet/Ryu SDN experiment, and architecture/graph visualizers.
- `results/tables/` — Quantitative evaluation tables (`evaluation_comparison.csv`, `lateral_movement_rankings.csv`).
- `results/figures/` — High-resolution (300 DPI) attack graphs, system architecture diagram, and before/after SDN containment visualizations.
