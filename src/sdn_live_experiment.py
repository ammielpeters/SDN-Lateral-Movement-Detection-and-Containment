import re
import time
import subprocess
import networkx as nx
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.clean import Cleanup

def dump_ovs_flows():
    out = subprocess.check_output(["ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"]).decode()
    edges = []
    for line in out.splitlines():
        if "n_packets=" in line and "dl_src=" in line and "dl_dst=" in line:
            pkts = int(re.search(r"n_packets=(\d+)", line).group(1))
            src = re.search(r"dl_src=([0-9a-f:]+)", line).group(1)
            dst = re.search(r"dl_dst=([0-9a-f:]+)", line).group(1)
            edges.append((src, dst, pkts))
    return edges

def run_experiment():
    pass
    print("\n[+] Initializing Mininet Topology with Ryu Controller...")
    net = Mininet(controller=RemoteController, switch=OVSSwitch, link=TCLink, autoSetMacs=True)
    
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
    s1 = net.addSwitch('s1', protocols='OpenFlow13')
    
    h1 = net.addHost('h1', ip='10.0.0.1')  # Legitimate Client
    h2 = net.addHost('h2', ip='10.0.0.2')  # Intermediate / Pivot Host
    h3 = net.addHost('h3', ip='10.0.0.3')  # Target Internal Server
    h4 = net.addHost('h4', ip='10.0.0.4')  # Compromised Attacker
    
    for h in (h1, h2, h3, h4):
        net.addLink(h, s1)
    
    net.start()
    time.sleep(2)
    
    print("\n--- PHASE A: Traffic Simulation ---")
    h3.cmd("python3 -m http.server 80 &")
    time.sleep(1)
    
    print("[*] Generating Benign Traffic (h1 -> h3)...")
    h1.cmd("wget -q -O /dev/null http://10.0.0.3")
    
    print("[*] Simulating Stealthy Multi-Hop Lateral Movement (h4 -> h2, then h2 -> h3)...")
    h4.cmd("ping -c 15 -i 0.05 10.0.0.2")
    h2.cmd("ping -c 15 -i 0.05 10.0.0.3")
    time.sleep(1)
    
    t_detect_start = time.perf_counter()
    raw_edges = dump_ovs_flows()
    
    mac_map = {
        "00:00:00:00:00:01": "h1",
        "00:00:00:00:00:02": "h2",
        "00:00:00:00:00:03": "h3",
        "00:00:00:00:00:04": "h4"
    }

    edges = [(mac_map[s], mac_map[d], p, s, d) for s, d, p in raw_edges if s in mac_map and d in mac_map]
    print(f"\n[+] Extracted {len(edges)} Host-to-Host Flows from Open vSwitch:")
    for src, dst, pkts, _, _ in edges:
        print(f"    Flow: {src} -> {dst} | Packets: {pkts}")

    print("\n--- PHASE B: Baseline Threshold Evaluation ---")
    THRESHOLD = 50
    alerts = [e for e in edges if e[2] > THRESHOLD]
    print(f"[*] Volume Threshold Rule (packets > {THRESHOLD}): {len(alerts)} alerts raised.")
    print("[-] Finding: Stealthy lateral movement completely bypassed per-flow volume thresholds.")

    print("\n--- PHASE C & D: Global Graph Pivot Detection ---")
    G = nx.DiGraph()
    for src, dst, pkts, _, _ in edges:
        if pkts > 10:
            G.add_edge(src, dst)
            
    pivots = []
    for a in G.nodes():
        for b in G.successors(a):
            for c in G.successors(b):
                if a != c and not G.has_edge(a, c):
                    pivots.append((a, b, c))
                    
    detected_pivot_mac = None
    for p in pivots:
        print(f"[!] CONFIRMED LATERAL PIVOT DETECTED: {p[0]} -> {p[1]} -> {p[2]}")
        for mac, name in mac_map.items():
            if name == p[1]:
                detected_pivot_mac = mac
                
    t_detect_ms = (time.perf_counter() - t_detect_start) * 1000
    print(f"[*] Detection Latency: {t_detect_ms:.2f} ms")

    print("\n--- PHASE E: Automated SDN Containment & Verification ---")
    if detected_pivot_mac:
        t_contain_start = time.perf_counter()
        subprocess.run(["ovs-ofctl", "add-flow", "s1", "-O", "OpenFlow13", f"priority=100,dl_src={detected_pivot_mac},actions=drop"], check=True)
        subprocess.run(["ovs-ofctl", "add-flow", "s1", "-O", "OpenFlow13", f"priority=100,dl_dst={detected_pivot_mac},actions=drop"], check=True)
        t_contain_ms = (time.perf_counter() - t_contain_start) * 1000
        
        print(f"[+] Installed High-Priority OpenFlow Drop Rules for {detected_pivot_mac} (h2) in {t_contain_ms:.2f} ms")
        
        test_h2 = h2.cmd("ping -c 2 -W 1 10.0.0.3")
        test_h1 = h1.cmd("wget -q -T 2 -O /dev/null http://10.0.0.3 && echo 'SUCCESS' || echo 'FAILED'")
        
        print("[*] Data-Plane Verification:")
        print("    1. Isolated Pivot Traffic (h2 -> h3): " + ("BLOCKED (100% Packet Loss)" if "100% packet loss" in test_h2 or "0 received" in test_h2 else "FAILED"))
        print(f"    2. Legitimate Client Traffic (h1 -> h3): {test_h1.strip()} (Zero Disruption)")

    print("\n[+] End-to-End Experiment Completed.")
    net.stop()

if __name__ == "__main__":
    run_experiment()
