#!/usr/bin/env python3
"""
detect_scan.py - Detect Nmap-style reconnaissance in a PCAP (Week 3).

Detects:
  1. Port scanning   : one source touching many distinct destination ports in a short window
  2. Scan type       : SYN (half-open) vs TCP-connect vs NULL/FIN/Xmas
  3. OS fingerprint  : Nmap's crafted probes (NULL flags, SYN|FIN|PSH|URG, ECN SYN, odd windows)
  4. Service enum    : known Nmap -sV / NSE HTTP probes (/nmaplowercheck, /HNAP1, /sdk, /evox/about ...)

Usage: python3 detect_scan.py capture.pcap [--ports 20] [--window 10] [--json out.json]
"""
import argparse, json, sys
from datetime import datetime, timezone
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, Raw

NMAP_HTTP_SIGS = ["/nmaplowercheck", "/HNAP1", "/sdk", "/evox/about", "Nmap Scripting Engine", "nice ports,/Trinity.txt.bak"]
F = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10, "URG": 0x20, "ECE": 0x40, "CWR": 0x80}

def analyse(path, min_ports, window):
    pkts = rdpcap(path)
    per_src = defaultdict(lambda: {"syn": [], "ports": set(), "odd": defaultdict(int),
                                   "handshakes": set(), "syn_ports": set(), "http": set(),
                                   "first": None, "last": None, "win1024_syn": 0})
    synack_from = defaultdict(set)  # (client, server) -> ports that answered SYN/ACK
    rst_back = defaultdict(int)
    for p in pkts:
        if not (IP in p and TCP in p):
            continue
        ip, tcp, t = p[IP], p[TCP], float(p.time)
        fl = int(tcp.flags) & 0xFF
        s = per_src[ip.src]
        s["first"] = t if s["first"] is None else s["first"]; s["last"] = t
        if fl & F["SYN"] and not fl & F["ACK"]:
            s["syn"].append((t, ip.dst, tcp.dport)); s["ports"].add((ip.dst, tcp.dport))
            if tcp.window == 1024: s["win1024_syn"] += 1
            if fl & (F["ECE"] | F["CWR"]) and fl != F["SYN"]: s["odd"]["ECN-SYN probe (OS fp)"] += 1
            if fl & (F["FIN"] | F["PSH"] | F["URG"]): s["odd"]["SYN|FIN|PSH|URG probe (OS fp)"] += 1
        elif fl == 0:
            s["odd"]["NULL-flag packet (NULL scan / OS fp)"] += 1
        elif fl & (F["FIN"] | F["PSH"] | F["URG"]) == (F["FIN"] | F["PSH"] | F["URG"]) and not fl & (F["SYN"] | F["ACK"]):
            s["odd"]["FIN|PSH|URG Xmas packet (Xmas scan / OS fp)"] += 1
        elif fl == F["FIN"]:
            s["odd"]["Bare FIN (FIN scan)"] += 1
        if fl & F["SYN"] and fl & F["ACK"]:
            synack_from[ip.dst].add((ip.src, tcp.sport))
        if fl & F["RST"] and not fl & F["ACK"] or fl == (F["RST"] | F["ACK"]):
            rst_back[ip.dst] += 1
        if Raw in p and tcp.dport in (80, 8080, 8000, 8888):
            data = bytes(p[Raw].load).decode("latin1", "ignore")
            for sig in NMAP_HTTP_SIGS:
                if sig in data:
                    s["http"].add(sig)

    findings = []
    for src, s in per_src.items():
        syns = sorted(s["syn"])
        # sliding window: max distinct (dst,port) pairs touched within `window` seconds
        best, j, seen = 0, 0, defaultdict(int)
        for i, (t, d, pt) in enumerate(syns):
            seen[(d, pt)] += 1
            while t - syns[j][0] > window:
                k = (syns[j][1], syns[j][2]); seen[k] -= 1
                if seen[k] == 0: del seen[k]
                j += 1
            best = max(best, len(seen))
        if best < min_ports and not s["http"] and not s["odd"]:
            continue
        open_ports = sorted({port for (_, port) in synack_from.get(src, [])})
        kinds = []
        if best >= min_ports:
            kinds.append("Port scan (Recon / T1595.001, T1046)")
            if s["win1024_syn"] >= 0.8 * max(1, len(syns)):
                kinds.append("Nmap default SYN scan fingerprint (SYN, window=1024)")
        if s["odd"]: kinds.append("OS fingerprinting probes (T1082 / T1595)")
        if s["http"]: kinds.append("Service enumeration (Nmap -sV / NSE HTTP probes)")
        findings.append({
            "source_ip": src,
            "first_seen": datetime.fromtimestamp(s["first"], timezone.utc).isoformat(), "last_seen": datetime.fromtimestamp(s["last"], timezone.utc).isoformat(),
            "distinct_ports_in_window": best, "window_sec": window,
            "total_syn": len(syns), "distinct_dst_ports": len({p for _, p in s["ports"]}),
            "syn_window_1024": s["win1024_syn"],
            "open_ports_seen": open_ports, "odd_flag_probes": dict(s["odd"]),
            "nmap_http_signatures": sorted(s["http"]), "classification": kinds,
            "severity": "HIGH" if len(kinds) >= 3 else "MEDIUM",
        })
    return findings

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--ports", type=int, default=20)
    ap.add_argument("--window", type=float, default=10); ap.add_argument("--json")
    a = ap.parse_args()
    res = analyse(a.pcap, a.ports, a.window)
    if not res:
        print("[OK] No scanning behaviour detected."); sys.exit(0)
    for r in res:
        print(f"[{r['severity']}] Scan activity from {r['source_ip']}")
        for k, v in r.items():
            if k not in ("source_ip", "severity"): print(f"    {k}: {v}")
    if a.json: json.dump(res, open(a.json, "w"), indent=2)
