import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

def draw_box(ax, x, y, w, h, title, subtitle="", facecolor="#ffffff", edgecolor="#1f2937", title_color="#111827", sub_color="#374151", lw=1.8, title_size=9.5, sub_size=8, bold=True, align="center"):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.015,rounding_size=0.02",
        facecolor=facecolor, edgecolor=edgecolor, linewidth=lw, zorder=2
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(x + w/2, y + h*0.64, title, ha=align, va="center", fontsize=title_size,
                fontweight="bold" if bold else "normal", color=title_color, zorder=3)
        ax.text(x + w/2, y + h*0.30, subtitle, ha=align, va="center", fontsize=sub_size,
                color=sub_color, zorder=3)
    else:
        ax.text(x + w/2, y + h/2, title, ha=align, va="center", fontsize=title_size,
                fontweight="bold" if bold else "normal", color=title_color, zorder=3)

def generate_architecture():
    os.makedirs("results/figures", exist_ok=True)
    fig, ax = plt.subplots(figsize=(11, 8.2))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Main Title
    ax.text(0.5, 0.965, "SDN-Based Lateral Movement Detection & Automated Containment Architecture",
            ha="center", va="center", fontsize=13, fontweight="bold", color="#0f172a")

    # ================= 1. DATA PLANE CONTAINER =================
    dp_container = FancyBboxPatch(
        (0.04, 0.62), 0.92, 0.30,
        boxstyle="round,pad=0.01,rounding_size=0.02",
        facecolor="#f8fafc", edgecolor="#2563eb", linewidth=2.0, linestyle="--", zorder=1
    )
    ax.add_patch(dp_container)
    ax.text(0.5, 0.898, "DATA PLANE (Mininet Network Emulation & Open vSwitch)",
            ha="center", va="center", fontsize=10.5, fontweight="bold", color="#1d4ed8")

    # Four Hosts
    hosts = [
        (0.07, "h1: Legitimate Client", "10.0.0.1 (Benign HTTP)", "#dcfce7", "#16a34a", "#14532d"),
        (0.29, "h2: Compromised Pivot", "10.0.0.2 (Stealth Relay)", "#ffedd5", "#ea580c", "#7c2d12"),
        (0.51, "h3: Target Server", "10.0.0.3 (Internal Asset)", "#dcfce7", "#16a34a", "#14532d"),
        (0.73, "h4: Attacker Origin", "10.0.0.4 (External Entry)", "#fee2e2", "#dc2626", "#7f1d1d"),
    ]
    for hx, htitle, hsub, fcol, ecol, tcol in hosts:
        draw_box(ax, hx, 0.78, 0.20, 0.085, htitle, hsub, facecolor=fcol, edgecolor=ecol, title_color=tcol, title_size=8.8, sub_size=7.5)
        # Vertical link to OVS
        cx = hx + 0.10
        ax.plot([cx, cx], [0.78, 0.735], color="#475569", lw=1.8, zorder=1)

    # Horizontal bus to OVS
    ax.plot([0.17, 0.83], [0.735, 0.735], color="#475569", lw=1.8, zorder=1)
    ax.plot([0.50, 0.50], [0.735, 0.71], color="#475569", lw=1.8, zorder=1)

    # Open vSwitch Box
    draw_box(ax, 0.22, 0.635, 0.56, 0.075,
             "Open vSwitch (s1) — OpenFlow 1.3 Data Plane",
             "Flow Forwarding Tables | Packet Counters | Priority-100 Drop Enforcement",
             facecolor="#dbeafe", edgecolor="#1d4ed8", title_color="#1e3a8a", title_size=9.5, sub_size=8)

    # ================= SOUTHBOUND INTERFACE ARROWS =================
    # Left Arrow: Telemetry Up/Down (Flow Stats + Auth Logs)
    ax.annotate("", xy=(0.33, 0.515), xytext=(0.33, 0.635),
                arrowprops=dict(arrowstyle="->", color="#0284c7", lw=2.4))
    ax.text(0.20, 0.575, "Southbound Telemetry\n(OVS Flow Stats + Auth Logs)",
            ha="center", va="center", fontsize=8.3, fontweight="bold", color="#0369a1",
            bbox=dict(boxstyle="round,pad=0.3", facecolor="#e0f2fe", edgecolor="#0284c7", lw=1))

    # Right Arrow: Containment Rules Up to Switch
    ax.annotate("", xy=(0.67, 0.635), xytext=(0.67, 0.515),
                arrowprops=dict(arrowstyle="->", color="#dc2626", lw=2.4))
    ax.text(0.805, 0.575, "OpenFlow 1.3 Control\n(Priority-100 Drop Rules | 41.89 ms)",
            ha="center", va="center", fontsize=8.3, fontweight="bold", color="#b91c1c",
            bbox=dict(boxstyle="round,pad=0.3", facecolor="#fee2e2", edgecolor="#dc2626", lw=1))

    # ================= 2. CONTROL & DETECTION PLANE CONTAINER =================
    cp_container = FancyBboxPatch(
        (0.04, 0.04), 0.92, 0.475,
        boxstyle="round,pad=0.01,rounding_size=0.02",
        facecolor="#f8fafc", edgecolor="#0f766e", linewidth=2.0, linestyle="--", zorder=1
    )
    ax.add_patch(cp_container)
    ax.text(0.5, 0.493, "CONTROL & DETECTION PLANE (Ryu SDN Controller + Python Analytics Engine)",
            ha="center", va="center", fontsize=10.5, fontweight="bold", color="#115e59")

    # Module 1: Telemetry Ingestion
    draw_box(ax, 0.07, 0.35, 0.39, 0.11,
             "1. Multi-Source Telemetry Ingestion",
             "• Polls OVS Flow Tables (ovs-ofctl dump-flows)\n• Fuses Network Flows with Windows NTLM Auth Logs",
             facecolor="#ffffff", edgecolor="#0d9488", title_color="#134e4a", title_size=9.2, sub_size=7.8)

    # Module 2: Graph Construction
    draw_box(ax, 0.54, 0.35, 0.39, 0.11,
             "2. Directed Communication Graph (NetworkX)",
             "• Builds Directed Graph G = (V, E) over Host Endpoints\n• Tracks Edge Packet Weights w(u, v) & Target Dispersion",
             facecolor="#ffffff", edgecolor="#0d9488", title_color="#134e4a", title_size=9.2, sub_size=7.8)

    # Arrow 1 -> 2
    ax.annotate("", xy=(0.535, 0.405), xytext=(0.465, 0.405),
                arrowprops=dict(arrowstyle="->", color="#0f766e", lw=2.2))

    # Module 3: Scoring & Pivot Engine (Full Width Center)
    draw_box(ax, 0.07, 0.195, 0.86, 0.115,
             "3. Composite Lateral Scoring & Non-Transitive Pivot Engine (6.87 ms Detection)",
             "• Composite Score: S_h = D_h × (D_h / A_h) × max(U_h, 1)  [100% Recall on LANL C17693; 95.7% FP Reduction]\n• Multi-Hop Pivot Detection: Identifies a -> b -> c where (a, c) ∉ E (Catches Low-and-Slow h4 -> h2 -> h3)",
             facecolor="#fefce8", edgecolor="#ca8a04", title_color="#854d0e", title_size=9.4, sub_size=7.9)

    # Arrow 2 -> 3
    ax.annotate("", xy=(0.735, 0.315), xytext=(0.735, 0.348),
                arrowprops=dict(arrowstyle="->", color="#0f766e", lw=2.2))

    # Module 4: Automated Containment
    draw_box(ax, 0.15, 0.06, 0.70, 0.095,
             "4. Automated OpenFlow 1.3 Micro-Segmentation (Ryu Controller)",
             "Installs High-Priority Drop Rules (dl_src=MAC_h2, dl_dst=MAC_h2, actions=drop)\nResult: 100% Pivot Packet Drop | 0% Disruption to Benign Traffic (h1 <-> h3)",
             facecolor="#fef2f2", edgecolor="#dc2626", title_color="#991b1b", title_size=9.3, sub_size=7.9)

    # Arrow 3 -> 4
    ax.annotate("", xy=(0.50, 0.16), xytext=(0.50, 0.193),
                arrowprops=dict(arrowstyle="->", color="#dc2626", lw=2.2))

    plt.tight_layout()
    out_path = "results/figures/system_architecture.png"
    plt.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"[+] Saved publication-grade architecture diagram to {out_path}")

if __name__ == "__main__":
    generate_architecture()
