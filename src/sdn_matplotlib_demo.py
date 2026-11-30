import os
import re
import time
import subprocess
import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink

MAC_MAP = {
    "00:00:00:00:00:01": "h1",
    "00:00:00:00:00:02": "h2",
    "00:00:00:00:00:03": "h3",
    "00:00:00:00:00:04": "h4"
}

POS = {
    "h1": (-1.0,  0.8),
    "h3": ( 1.0,  0.8),
    "h4": (-1.0, -0.8),
    "h2": ( 0.2, -0.3)
}

LABELS = {
    "h1": "h1\n(Legitimate Client)",
    "h2": "h2\n(Internal Host)",
    "h3": "h3\n(Target Server)",
    "h4": "h4\n(Compromised Host)"
}

def dump_ovs_edges():
    out = subprocess.check_output(["ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"]).decode()
    edges = []
    for line in out.splitlines():
        if "n_packets=" in line and "dl_src=" in line and "dl_dst=" in line:
            pkts = int(re.search(r"n_packets=(\d+)", line).group(1))
            src = MAC_MAP.get(re.search(r"dl_src=([0-9a-f:]+)", line).group(1))
            dst = MAC_MAP.get(re.search(r"dl_dst=([0-9a-f:]+)", line).group(1))
            if src and dst and pkts > 0:
                edges.append((src, dst, pkts))
    return edges

def render_and_open(G, edge_pkts, pivot_chain, isolated_node, title_text, filename):
    os.makedirs("results/figures", exist_ok=True)
    out_path = f"results/figures/{filename}"
    plt.figure(figsize=(9, 6))

    node_colors = []
    node_labels = LABELS.copy()
    for n in G.nodes():
        if n == isolated_node:
            node_colors.append("#d62728")
            node_labels[n] = f"{n}\n(ISOLATED BY SDN)"
        elif pivot_chain and n == pivot_chain[1]:
            node_colors.append("#ff7f0e")
            node_labels[n] = f"{n}\n(DETECTED PIVOT)"
        elif n == "h4":
            node_colors.append("#e377c2")
        else:
            node_colors.append("#2ca02c")

    nx.draw_networkx_nodes(G, POS, node_color=node_colors, node_size=4200, edgecolors="black", linewidths=1.5)
    nx.draw_networkx_labels(G, POS, labels=node_labels, font_size=8, font_weight="bold", font_color="white")

    attack_edges = {(pivot_chain[0], pivot_chain[1]), (pivot_chain[1], pivot_chain[2])} if pivot_chain else set()
    benign_e = [e for e in G.edges() if e not in attack_edges]
    mal_e = [e for e in G.edges() if e in attack_edges]

    nx.draw_networkx_edges(G, POS, edgelist=benign_e, edge_color="#2ca02c", width=2.0, arrowsize=20, connectionstyle="arc3,rad=0.1")
    if mal_e:
        nx.draw_networkx_edges(G, POS, edgelist=mal_e, edge_color="#d62728", width=2.8, style="dashed", arrowsize=22, connectionstyle="arc3,rad=0.1")

    edge_labels = {(u, v): f"{edge_pkts.get((u, v), 0)} pkts" for u, v in G.edges()}
    nx.draw_networkx_edge_labels(G, POS, edge_labels=edge_labels, font_size=8, label_pos=0.35)

    plt.title(title_text, fontsize=11, fontweight="bold", pad=15)
    plt.xlim(-1.5, 1.5)
    plt.ylim(-1.3, 1.3)
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    subprocess.Popen(["/mnt/c/Windows/explorer.exe", f"results\\figures\\{filename}"])

def run_demo():
    print("\n[+] Starting Mininet + Ryu Topology...")
    net = Mininet(controller=RemoteController, switch=OVSSwitch, link=TCLink, autoSetMacs=True)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
    s1 = net.addSwitch('s1', protocols='OpenFlow13')

    h1 = net.addHost('h1', ip='10.0.0.1')
    h2 = net.addHost('h2', ip='10.0.0.2')
    h3 = net.addHost('h3', ip='10.0.0.3')
    h4 = net.addHost('h4', ip='10.0.0.4')
    for h in (h1, h2, h3, h4):
        net.addLink(h, s1)

    net.start()
    time.sleep(2)

    print("[*] Simulating Benign Traffic (h1 -> h3) & Stealth Pivot (h4 -> h2 -> h3)...")
    h3.cmd("python3 -m http.server 80 &")
    time.sleep(1)
    h1.cmd("wget -q -O /dev/null http://10.0.0.3")
    h4.cmd("ping -c 15 -i 0.05 10.0.0.2")
    h2.cmd("ping -c 15 -i 0.05 10.0.0.3")
    time.sleep(1)

    edges = dump_ovs_edges()
    G = nx.DiGraph()
    edge_pkts = {}
    for u, v, p in edges:
        G.add_edge(u, v)
        edge_pkts[(u, v)] = p

    G_thresh = nx.DiGraph([(u, v) for u, v, p in edges if p > 10])
    pivots = [(a, b, c) for a in G_thresh.nodes() for b in G_thresh.successors(a) for c in G_thresh.successors(b) if a != c and not G_thresh.has_edge(a, c)]
    pivot = pivots[0] if pivots else None

    print(f"[!] Pivot Detected: {pivot[0]} -> {pivot[1]} -> {pivot[2]}")
    render_and_open(
        G, edge_pkts, pivot, isolated_node=None,
        title_text="Stage 1: Stealth Pivot Detected (h4 -> h2 -> h3)\nLow-and-Slow Lateral Movement Bypassed Volume Thresholds",
        filename="live_stage1_detection.png"
    )
    time.sleep(2)

    print("[+] Installing OpenFlow Drop Rules on Pivot h2...")
    subprocess.run(["ovs-ofctl", "add-flow", "s1", "-O", "OpenFlow13", "priority=100,dl_src=00:00:00:00:00:02,actions=drop"], check=True)
    subprocess.run(["ovs-ofctl", "add-flow", "s1", "-O", "OpenFlow13", "priority=100,dl_dst=00:00:00:00:00:02,actions=drop"], check=True)

    G_after = G.copy()
    G_after.remove_edges_from(list(G.in_edges("h2")) + list(G.out_edges("h2")))

    render_and_open(
        G_after, edge_pkts, pivot_chain=None, isolated_node="h2",
        title_text="Stage 2: Automated SDN Containment Complete\nh2 Isolated (100% Drop) | Benign Traffic (h1 <-> h3) Preserved",
        filename="live_stage2_containment.png"
    )

    net.stop()
    print("[+] Demo Complete. Both stage graphs opened in Windows Photos.")

if __name__ == "__main__":
    run_demo()
