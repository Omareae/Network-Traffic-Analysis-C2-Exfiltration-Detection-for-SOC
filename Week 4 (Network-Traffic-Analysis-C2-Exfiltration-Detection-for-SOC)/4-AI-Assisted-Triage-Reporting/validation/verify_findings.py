#!/usr/bin/env python3
"""verify_findings.py - re-derives every headline finding of the final report from the RAW Zeek/Suricata logs.
Each check prints PASS/FAIL with the evidence value. Output is saved in validation/verify_findings_result.txt.
Run: python3 validation/verify_findings.py"""
import os, re, sys, statistics as st
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "..", "..", "2-Protocol Analysis & Anomaly Identification", "Logs")
def z(f):
    cols, rows = None, []
    for l in open(os.path.join(LOG, f), errors="ignore"):
        if l.startswith("#fields"): cols = l.rstrip("\n").split("\t")[1:]
        elif not l.startswith("#") and cols: rows.append(dict(zip(cols, l.rstrip("\n").split("\t"))))
    return rows
conn, dns, ssl, http = z("conn.log"), z("dns.log"), z("ssl.log"), z("http.log")
C2 = "153.92.1.49"; HOST = "10.1.21.58"; res = []
def chk(fid, claim, ok, evidence): res.append((fid, claim, ok, evidence)); print(f"[{'PASS' if ok else 'FAIL'}] {fid} {claim}\n        evidence: {evidence}")

a = [r for r in dns if r["query"] == "whitepepper.su" and r["qtype_name"] == "A"]
chk("F01", "whitepepper.su resolves to 153.92.1.49", any(C2 in r["answers"] for r in a), f"{len(a)} A-record answers, e.g. {a[0]['answers']}")
s = [r for r in ssl if r["server_name"] == "whitepepper.su"]
chk("F02", "16 TLS 1.3 sessions to whitepepper.su, all established", len(s) == 16 and all(r["version"] == "TLSv13" and r["established"] == "T" for r in s), f"{len(s)} sessions, versions={set(r['version'] for r in s)}")
up = sorted([int(r["orig_bytes"]) for r in conn if r["id.resp_h"] == C2 and r["id.resp_p"] == "443" and r["orig_bytes"].isdigit() and int(r["orig_bytes"]) > 100000])
chk("F03", "3 large uploads to C2:443 total 2,060,468 B", up == [253261, 387597, 1419610] and sum(up) == 2060468, f"{up} sum={sum(up):,}")
t = sorted(float(r["ts"]) for r in conn if r["id.resp_h"] == C2 and r["id.resp_p"] == "443")
g = [b - a_ for a_, b in zip(t, t[1:])]; run = [x for x in g if 0.65 <= x <= 0.75]
chk("F04", "beacon burst: >=6 consecutive gaps ~0.70 s", len(run) >= 6 and st.pstdev(run[:6]) / st.mean(run[:6]) < 0.05, f"{len(run)} gaps in 0.65-0.75 s; first six = {[round(x,2) for x in run[:6]]}")
h = [r for r in http if r["host"] == "whitepepper.su" and r["uri"].startswith("/api/set_agent")]
pb = sorted(int(r["request_body_len"]) for r in h if r["method"] == "POST")
chk("F05", "HTTP set_agent: 2 GET + 2 POST (bodies 7,975 and 8,023 B) to whitepepper.su", pb == [7975, 8023] and sum(r["method"] == "GET" for r in h) == 2, f"GET={sum(r['method']=='GET' for r in h)} POST bodies={pb}")
st_ = [r for r in conn if r["id.resp_h"] == "104.21.46.67"]
chk("F06", "~15.2 MB inbound from arch.filemegahab4.sbs (104.21.46.67)", len(st_) == 1 and int(st_[0]["resp_bytes"]) == 15185976, f"resp_bytes={st_[0]['resp_bytes']}, orig_bytes={st_[0]['orig_bytes']}")
chk("F07", "No DNS tunnelling indicators (no TXT/NULL, no label >50 chars)", not any(r["qtype_name"] in ("TXT", "NULL") for r in dns) and not any(len(p) > 50 for r in dns for p in r["query"].split(".")), f"qtypes={dict(Counter(r['qtype_name'] for r in dns))}")
ports = sorted({int(r["id.resp_p"]) for r in conn if r["id.orig_h"] == HOST and r["proto"] == "tcp"})
chk("F08", "TCP destination ports limited to known services", set(ports) <= {80, 88, 135, 139, 389, 443, 445, 5228, 49668, 49667, 49669, 49670, 49671}, f"ports={ports}")
smb = {r["id.resp_h"] for r in conn if r["id.resp_p"] == "445"}
chk("F09", "SMB only between workstation and the DC 10.1.21.2", smb == {"10.1.21.2"}, f"SMB destinations={smb}")
ioc = {"whitepepper.su": "153.92.1.49", "whooptm.cyou": "62.72.32.156", "holiday-forever.cc": "80.97.160.24", "communicationfirewall-security.cc": "104.21.9.36", "media.megafilehub4.lat": "104.21.48.156", "arch.filemegahab4.sbs": "104.21.46.67"}
bad = [dm for dm, ip in ioc.items() if not any(r["query"] == dm and ip in r["answers"] for r in dns)]
chk("F10", "IOC domain -> IP pairs match dns.log", not bad, f"mismatches={bad or 'none'}")
who = {r["id.orig_h"] for r in dns if any(dm in r["query"] for dm in ioc)}
chk("F11", "Only 10.1.21.58 queried the IOC domains", who == {HOST}, f"clients={who}")
sig = Counter(); n = 0
for l in open(os.path.join(LOG, "fast.log"), errors="ignore"):
    m = re.search(r"\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\]", l)
    if m: sig[m.group(1)] += 1; n += 1
chk("F12", "Suricata: 55 alerts, 12 unique signatures", n == 55 and len(sig) == 12, f"{n} alerts, {len(sig)} signatures")
big = sorted(((r["id.resp_h"], int(r["resp_bytes"])) for r in conn if r["resp_bytes"].isdigit() and r["id.orig_h"] == HOST), key=lambda x: -x[1])[0]
chk("F13", "Largest inbound transfer overall is the staging download", big == ("104.21.46.67", 15185976), f"largest inbound={big}")
print(f"\n{sum(1 for r in res if r[2])}/{len(res)} checks passed"); sys.exit(0 if all(r[2] for r in res) else 1)
