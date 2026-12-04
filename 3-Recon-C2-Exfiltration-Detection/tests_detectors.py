#!/usr/bin/env python3
"""Self-test for detect_c2.py using SYNTHETIC Zeek logs (benign background + simulated beacon/DGA/tunnel names).
Run: python3 tests_detectors.py   -> prints PASS/FAIL per check."""
import os, random, sys, tempfile, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("d", os.path.join(here, "detection", "detect_c2.py")); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
random.seed(7)
H_CONN = "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state".split("\t")
def conn(rows): return [dict(zip(H_CONN, r)) for r in rows]
t0, rows = 1_700_000_000.0, []
# 1) 60s beacon with 8% jitter, constant size  -> MUST be detected
t = t0
for i in range(30):
    t += 60 * random.uniform(0.92, 1.08); rows.append((t, f"B{i}", "10.0.0.5", "50000", "45.77.10.20", "443", "tcp", "ssl", "0.4", "512", "1024", "SF"))
# 2) benign human-like browsing (random gaps, random sizes) -> MUST NOT be detected
t = t0
for i in range(40):
    t += random.expovariate(1 / 30); rows.append((t, f"N{i}", "10.0.0.5", "51000", "45.77.10.21", "443", "tcp", "ssl", "1.0", str(random.randint(300, 9000)), str(random.randint(1000, 90000)), "SF"))
# 3) 5 MB upload -> MUST be flagged as exfil
rows.append((t0 + 500, "X1", "10.0.0.5", "52000", "45.77.10.22", "443", "tcp", "ssl", "30", "5000000", "3000", "SF"))
C = conn(sorted(rows, key=lambda r: r[0]))
names = {"45.77.10.20": {"update-check.top"}}
beacons = d.beaconing(C, names); ex, cum = d.exfil(C, names)
dns = [{"query": q, "qtype_name": "A", "answers": "-"} for q in
       ["xjkqpzvhwltrb.com", "q7z9k2m4x8v1b3n5.net", "www.google.com", "mail.example.org", "cloudflareinsights.com", "microsoft.com"]]
dns += [{"query": "A" * 60 + ".evil.example", "qtype_name": "TXT", "answers": "-"}]
dns += [{"query": f"{i:04x}.t.exfil.example", "qtype_name": "A", "answers": "-"} for i in range(25)]
dga, tun = d.dga_and_tunnel(dns)
ok = lambda c, m: print(("PASS" if c else "FAIL"), "-", m) or c
res = [ok(any(b["dst"] == "45.77.10.20" for b in beacons), "60s jittered beacon detected"),
       ok(not any(b["dst"] == "45.77.10.21" for b in beacons), "random browsing NOT flagged as beacon"),
       ok(any(e["dst"] == "45.77.10.22" for e in ex), "5 MB upload flagged as exfil"),
       ok(any(r["domain"] == "xjkqpzvhwltrb.com" and r["dga_like"] for r in dga), "random-letter domain flagged DGA-like"),
       ok(any(r["domain"] == "q7z9k2m4x8v1b3n5.net" and r["dga_like"] for r in dga), "alphanumeric domain flagged DGA-like"),
       ok(not any(r["domain"] in ("www.google.com", "microsoft.com", "cloudflareinsights.com", "mail.example.org") for r in dga), "legit domains NOT flagged"),
       ok(any(t["type"] == "DNSTUN_QTYPE" for t in tun) and any(t["type"] == "DNSTUN_LONG_LABEL" for t in tun), "TXT query + long label flagged as tunnelling"),
       ok(any(t["type"] == "DNSTUN_MANY_SUBDOMAINS" for t in tun), "subdomain flood flagged as tunnelling")]
print(f"\n{sum(res)}/{len(res)} checks passed"); sys.exit(0 if all(res) else 1)
