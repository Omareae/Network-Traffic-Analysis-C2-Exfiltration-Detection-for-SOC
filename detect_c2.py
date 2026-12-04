#!/usr/bin/env python3
"""
detect_c2.py - C2 beaconing / exfiltration / DGA / DNS-tunnelling detector for Zeek logs (Week 3).
Pure standard library. Reads conn.log, dns.log, ssl.log (Zeek TSV format).

Detections
  [BEACON]  Burst-aware beaconing: the longest run of >=MIN_RUN consecutive connections to the same
            (src,dst,port) whose inter-arrival times stay within +/-TOL of the run median
            (low jitter) AND whose payload sizes are near-identical.
  [EXFIL]   Large outbound transfers: orig_bytes >= MIN_BYTES and orig/resp ratio >= RATIO to an
            external IP. Also cumulative upload per destination.
  [DGA]     Suspicious domains in dns.log: Shannon entropy, length, digit ratio, consonant run,
            plus cheap/abused TLD list. Reported with a score, not a verdict.
  [DNSTUN]  DNS tunnelling heuristics: TXT/NULL queries, long labels, many unique subdomains.

Usage: python3 detect_c2.py <zeek_log_dir> [--json out.json]
"""
import sys, os, math, json, re, argparse, statistics as st
from collections import defaultdict, Counter
from ipaddress import ip_address
from datetime import datetime, timezone

# ---- tunable thresholds -------------------------------------------------
MIN_RUN, TOL, SIZE_CV = 5, 0.15, 0.10          # beaconing
MIN_BYTES, RATIO = 100_000, 20                 # exfil
RISKY_TLDS = {"su","cc","cyou","lat","sbs","top","xyz","click","icu","monster","buzz","work","rest","tk","ml","ga","cf","gq"}
ENTROPY_T, LEN_T = 3.6, 25                     # DGA
# --------------------------------------------------------------------------

def zeek(path):
    cols, rows = None, []
    if not os.path.exists(path): return rows
    for l in open(path, encoding="utf-8", errors="ignore"):
        if l.startswith("#fields"): cols = l.rstrip("\n").split("\t")[1:]
        elif not l.startswith("#") and cols:
            v = l.rstrip("\n").split("\t"); rows.append(dict(zip(cols, v)))
    return rows

def num(x):
    try: return float(x)
    except Exception: return None

def is_private(ip):
    try: return ip_address(ip).is_private
    except Exception: return False

def ts(t): return datetime.fromtimestamp(float(t), timezone.utc).strftime("%H:%M:%S.%f")[:-3]

def cv(v): return (st.pstdev(v) / st.mean(v)) if len(v) > 1 and st.mean(v) else 0.0

def entropy(s):
    c = Counter(s); n = len(s)
    return -sum(k / n * math.log2(k / n) for k in c.values())

def ip_to_names(dns, ssl):
    m = defaultdict(set)
    for r in dns:
        for a in r.get("answers", "-").split(","):
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", a): m[a].add(r["query"])
    for r in ssl:
        if r.get("server_name", "-") != "-": m[r["id.resp_h"]].add(r["server_name"])
    return m

def beaconing(conn, names):
    grp = defaultdict(list)
    for r in conn:
        if is_private(r["id.resp_h"]): continue
        grp[(r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])].append(r)
    out = []
    for (src, dst, port), rows in grp.items():
        rows.sort(key=lambda r: float(r["ts"]))
        if len(rows) < MIN_RUN: continue
        t = [float(r["ts"]) for r in rows]
        gaps = [b - a for a, b in zip(t, t[1:])]
        best = (0, 0)  # (length, start)
        for i in range(len(gaps)):
            run = [gaps[i]]
            for j in range(i + 1, len(gaps)):
                med = st.median(run + [gaps[j]])
                if all(abs(g - med) <= TOL * med for g in run + [gaps[j]]): run.append(gaps[j])
                else: break
            if len(run) > best[0]: best = (len(run), i)
        n, i = best
        if n + 1 < MIN_RUN: continue
        seg = rows[i:i + n + 1]; segg = gaps[i:i + n]
        ob = [num(r["orig_bytes"]) or 0 for r in seg]; rb = [num(r["resp_bytes"]) or 0 for r in seg]
        size_cv = max(cv(ob), cv(rb))
        # ignore the lone large outlier when judging size regularity (exfil rides on a beacon)
        same_size = sum(1 for x in ob if abs(x - st.median(ob)) <= 0.1 * st.median(ob)) / len(ob)
        score = 40 + min(n, 10) * 3 + (20 if size_cv <= SIZE_CV or same_size >= .7 else 0)
        score += 10 if any(tld_of(d) in RISKY_TLDS for d in names.get(dst, [])) else 0
        out.append({"type": "BEACON", "src": src, "dst": dst, "port": port,
                    "domains": sorted(names.get(dst, [])), "run_connections": n + 1,
                    "interval_median_s": round(st.median(segg), 3), "interval_cv": round(cv(segg), 3),
                    "run_start_utc": ts(seg[0]["ts"]), "run_end_utc": ts(seg[-1]["ts"]),
                    "orig_bytes_median": st.median(ob), "resp_bytes_median": st.median(rb),
                    "same_size_ratio": round(same_size, 2), "score": min(score, 100),
                    "whole_session_conns": len(rows), "whole_session_interval_cv": round(cv(gaps), 2)})
    return sorted(out, key=lambda x: -x["score"])

def tld_of(d): return d.rstrip(".").split(".")[-1].lower()

def exfil(conn, names):
    tot = defaultdict(lambda: [0, 0, 0])
    out = []
    for r in conn:
        dst = r["id.resp_h"]
        if is_private(dst): continue
        ob, rb = num(r["orig_bytes"]) or 0, num(r["resp_bytes"]) or 0
        k = (r["id.orig_h"], dst); tot[k][0] += ob; tot[k][1] += rb; tot[k][2] += 1
        if ob >= MIN_BYTES and ob / max(rb, 1) >= RATIO:
            out.append({"type": "EXFIL_SESSION", "src": r["id.orig_h"], "dst": dst, "port": r["id.resp_p"],
                        "domains": sorted(names.get(dst, [])), "time_utc": ts(r["ts"]),
                        "bytes_out": int(ob), "bytes_in": int(rb), "ratio": round(ob / max(rb, 1), 1),
                        "duration_s": num(r["duration"])})
    cum = [{"type": "EXFIL_CUMULATIVE", "src": s, "dst": d, "domains": sorted(names.get(d, [])),
            "total_bytes_out": v[0], "total_bytes_in": v[1], "connections": v[2]}
           for (s, d), v in tot.items() if v[0] >= 1_000_000]
    return sorted(out, key=lambda x: -x["bytes_out"]), sorted(cum, key=lambda x: -x["total_bytes_out"])

def dga_and_tunnel(dns):
    seen, out = {}, []
    base_sub = defaultdict(set)
    tun = []
    for r in dns:
        q = r.get("query", "-").lower().rstrip(".")
        if q in ("-", "") or q.endswith((".arpa", ".local")) or q.startswith("_"): continue
        parts = q.split(".")
        if len(parts) >= 2: base_sub[".".join(parts[-2:])].add(q)
        if r.get("qtype_name") in ("TXT", "NULL"): tun.append({"type": "DNSTUN_QTYPE", "query": q, "qtype": r["qtype_name"]})
        if any(len(p) > 50 for p in parts): tun.append({"type": "DNSTUN_LONG_LABEL", "query": q})
        if q in seen: continue
        sld = parts[-2] if len(parts) >= 2 else q
        reasons, score = [], 0
        core = sld.replace("-", "")
        e = entropy(core)
        vowels = sum(c in "aeiou" for c in core) / max(len(core), 1)
        digits = sum(c.isdigit() for c in core) / max(len(core), 1)
        run = bool(re.search(r"[^aeiou\d]{6,}", core))
        # Entropy alone flags long dictionary-word domains (cloudflareinsights, ...) -> require a 2nd signal
        dga_like = e >= ENTROPY_T and len(core) >= 10 and (vowels < 0.20 or vowels > 0.55 or digits > 0.25 or run)
        if dga_like: reasons.append(f"DGA-like: entropy {e:.2f}, vowels {vowels:.0%}"); score += 55
        if len(sld) >= LEN_T: reasons.append(f"long second-level label ({len(sld)})"); score += 15
        if parts[-1] in RISKY_TLDS: reasons.append(f"abused/cheap TLD .{parts[-1]}"); score += 30
        if score >= 30: seen[q] = 1; out.append({"type": "SUSPICIOUS_DOMAIN", "domain": q, "score": min(score, 100),
                                                  "reasons": reasons, "dga_like": dga_like})
    for b, subs in base_sub.items():
        if len(subs) >= 20 and not b.endswith(("microsoft.com", "windows.com", "google.com")):
            tun.append({"type": "DNSTUN_MANY_SUBDOMAINS", "base": b, "unique_subdomains": len(subs)})
    return sorted(out, key=lambda x: -x["score"]), tun

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("logdir"); ap.add_argument("--json")
    a = ap.parse_args()
    conn, dns, ssl = (zeek(os.path.join(a.logdir, f)) for f in ("conn.log", "dns.log", "ssl.log"))
    names = ip_to_names(dns, ssl)
    b = beaconing(conn, names); ex, cum = exfil(conn, names); dga, tun = dga_and_tunnel(dns)
    print(f"Parsed: {len(conn)} conn, {len(dns)} dns, {len(ssl)} ssl records\n")
    print("=== [BEACON] burst-aware beaconing candidates ===")
    for r in b: print(f"  score {r['score']:3d}  {r['src']} -> {r['dst']}:{r['port']} {r['domains']}\n"
                      f"      {r['run_connections']} conns, median interval {r['interval_median_s']}s (CV {r['interval_cv']}), "
                      f"{r['run_start_utc']}-{r['run_end_utc']} UTC, out~{int(r['orig_bytes_median'])}B / in~{int(r['resp_bytes_median'])}B, "
                      f"same-size {r['same_size_ratio']}\n      whole-session: {r['whole_session_conns']} conns, CV {r['whole_session_interval_cv']}")
    if not b: print("  none")
    print("\n=== [EXFIL] large outbound sessions ===")
    for r in ex: print(f"  {r['time_utc']} {r['src']} -> {r['dst']}:{r['port']} {r['domains']}  out={r['bytes_out']:,}B in={r['bytes_in']:,}B ratio={r['ratio']}x")
    for r in cum: print(f"  cumulative {r['src']} -> {r['dst']} {r['domains']}: {r['total_bytes_out']:,}B out over {r['connections']} conns")
    if not ex: print("  none")
    print("\n=== [DGA] suspicious domains (score-ranked) ===")
    for r in dga: print(f"  score {r['score']:3d}  {r['domain']:40s} {', '.join(r['reasons'])}  dga_like={r['dga_like']}")
    if not dga: print("  none")
    print("\n=== [DNSTUN] tunnelling heuristics ===")
    for r in tun: print("  ", r)
    if not tun: print("  none (no TXT/NULL, no long labels, no subdomain floods)")
    if a.json: json.dump({"beacon": b, "exfil": ex, "exfil_cumulative": cum, "domains": dga, "dns_tunnel": tun}, open(a.json, "w"), indent=2)
