#!/usr/bin/env python3
"""
ollama_triage.py - AI-assisted network triage with a LOCAL LLM (Ollama).  Week 4.

1. Builds a compact, factual "evidence pack" from the Zeek/Suricata logs (computed by code, not by the model).
2. Fills one of the prompts from prompt_library (P1..P8) with that evidence.
3. Sends it to a local Ollama server (default http://localhost:11434) and saves the answer with metadata.

The model NEVER sees raw PCAPs. Its output is a DRAFT: run verify_ai_output.py on it, then validate manually
and record the result in validation/AI_Validation_Log.md.

Examples
  python3 ollama_triage.py --list
  python3 ollama_triage.py --prompt P1 --dry-run                 # show the exact prompt, no model call
  python3 ollama_triage.py --prompt P1 --model llama3.2:3b       # real run (needs: ollama pull llama3.2:3b)
  python3 ollama_triage.py --all --model qwen2.5:7b
"""
import argparse, hashlib, importlib.util, json, os, re, sys, time, urllib.request
from collections import Counter
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LOGDIR = os.environ.get("ZEEK_LOGS", os.path.join(ROOT, "2-Protocol Analysis & Anomaly Identification", "Logs"))
DETECT = os.path.join(ROOT, "3-Recon-C2-Exfiltration-Detection", "detection", "detect_c2.py")
OUT = os.path.join(HERE, "..", "ai_outputs")

spec = importlib.util.spec_from_file_location("detect_c2", DETECT); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)

SYSTEM = ("You are a SOC Tier-2 network analyst assistant. Use ONLY the EVIDENCE block. "
          "Never invent IPs, domains, byte counts, times or CVEs. If something is not in the evidence write 'NOT IN EVIDENCE'. "
          "Quote values exactly as given. Mark every statement as OBSERVED (directly in evidence) or INFERRED (your reasoning). Be concise.")

PROMPTS = {
 "P1": ("PCAP findings summary",
        "Summarise the network findings for the analyst in 8 bullet points maximum. For each bullet give the host, the destination (IP and domain), and the numbers. End with one line stating overall severity and why."),
 "P2": ("Investigation questions",
        "List 10 follow-up investigation questions an analyst should answer next (endpoint, proxy, EDR, threat intel, email). For each question state which evidence in the pack motivates it."),
 "P3": ("IOC summary",
        "Produce an IOC table (type | value | role | confidence high/medium/low | evidence field). Use only indicators present in the evidence. Then list indicators that are probably benign and should NOT be blocked."),
 "P4": ("Report section drafter",
        "Draft the 'Technical Findings' section of an incident report: (1) C2 communication, (2) data exfiltration, (3) payload staging. Use short paragraphs with exact numbers. Add a 'Confidence and gaps' paragraph."),
 "P5": ("Alert triage (true/false positive)",
        "Classify each Suricata signature in 'suricata_signatures' as TRUE_POSITIVE, FALSE_POSITIVE or NEEDS_REVIEW. Give a one-sentence reason that references other evidence (e.g. matching DNS/TLS/HTTP records)."),
 "P6": ("MITRE ATT&CK suggestions",
        "Map the OBSERVED behaviour to MITRE ATT&CK techniques (ID, name, evidence, OBSERVED or INFERRED). Do not map anything that is not supported by the evidence."),
 "P7": ("Detection recommendations",
        "Propose 6 detections (Suricata/Zeek/SIEM logic) with the exact fields and thresholds, based on the beaconing and exfiltration numbers in the evidence. Mention one expected false positive for each."),
 "P8": ("Executive summary",
        "Write a non-technical executive summary (max 150 words): what happened, how bad, what we recommend now. No jargon, no invented facts."),
}

def build_evidence():
    conn, dns, ssl = (d.zeek(os.path.join(LOGDIR, f)) for f in ("conn.log", "dns.log", "ssl.log"))
    http = d.zeek(os.path.join(LOGDIR, "http.log"))
    names = d.ip_to_names(dns, ssl)
    ts = sorted(float(r["ts"]) for r in conn)
    tot = {}
    for r in conn:
        if d.is_private(r["id.resp_h"]): continue
        k = r["id.resp_h"]; t = tot.setdefault(k, [0, 0, 0]); t[0] += d.num(r["orig_bytes"]) or 0; t[1] += d.num(r["resp_bytes"]) or 0; t[2] += 1
    top_out = sorted(tot.items(), key=lambda kv: -kv[1][0])[:5]
    top_in = sorted(tot.items(), key=lambda kv: -kv[1][1])[:4]
    row = lambda kv: {"dst_ip": kv[0], "domains": sorted(names.get(kv[0], []))[:2], "bytes_out": int(kv[1][0]), "bytes_in": int(kv[1][1]), "connections": kv[1][2]}
    b = d.beaconing(conn, names); ex, cum = d.exfil(conn, names); dga, tun = d.dga_and_tunnel(dns)
    sigs = Counter()
    fl = os.path.join(LOGDIR, "fast.log")
    if os.path.exists(fl):
        for l in open(fl, errors="ignore"):
            m = re.search(r"\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\]", l)
            if m: sigs[(m.group(1), m.group(2))] += 1
    ev = {
      "capture": {"conn_records": len(conn), "dns_records": len(dns), "tls_records": len(ssl),
                  "start_utc": datetime.fromtimestamp(ts[0], timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                  "end_utc": datetime.fromtimestamp(ts[-1], timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                  "suspected_infected_host": "10.1.21.58", "domain_controller": "10.1.21.2"},
      "top_external_by_bytes_out": [row(x) for x in top_out],
      "top_external_by_bytes_in": [row(x) for x in top_in],
      "beacon_candidates": [{k: v for k, v in x.items() if k in ("src", "dst", "port", "domains", "run_connections", "interval_median_s", "interval_cv", "orig_bytes_median", "resp_bytes_median", "run_start_utc", "run_end_utc", "score")} for x in b],
      "large_outbound_sessions": [{k: v for k, v in x.items() if k in ("dst", "port", "domains", "time_utc", "bytes_out", "bytes_in", "ratio")} for x in ex],
      "derived_totals": {"sum_of_large_outbound_sessions_bytes": int(sum(x["bytes_out"] for x in ex)),
                         "note": "sum of the large_outbound_sessions entries (all to the same C2 IP:port)"},
      "suspicious_domains": [{"domain": x["domain"], "reasons": x["reasons"]} for x in dga],
      "dns_tunnelling_indicators": tun or "none",
      "http_to_suspicious_hosts": [{"time": datetime.fromtimestamp(float(r["ts"]), timezone.utc).strftime("%H:%M:%S"), "method": r["method"], "host": r["host"], "uri": r["uri"].split("&")[0][:60], "status": r["status_code"], "request_body_len": r["request_body_len"]} for r in http if "whitepepper" in r["host"]],
      "suricata_signatures": [{"sid": s, "name": n, "count": c} for (s, n), c in sigs.most_common()],
    }
    return json.dumps(ev, indent=1)

def make_prompt(pid, evidence):
    title, task = PROMPTS[pid]
    return f"{SYSTEM}\n\nTASK ({pid} - {title}): {task}\n\nEVIDENCE (JSON):\n{evidence}\n"

def call_ollama(host, model, prompt):
    req = urllib.request.Request(host.rstrip("/") + "/api/generate", method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0.1, "num_ctx": 8192}}).encode())
    with urllib.request.urlopen(req, timeout=900) as r: return json.loads(r.read())["response"]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--prompt", choices=sorted(PROMPTS)); ap.add_argument("--all", action="store_true")
    ap.add_argument("--model", default="llama3.2:3b"); ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--dry-run", action="store_true"); ap.add_argument("--list", action="store_true"); ap.add_argument("--evidence", action="store_true")
    a = ap.parse_args()
    if a.list:
        for k, (t, _) in PROMPTS.items(): print(k, "-", t)
        sys.exit()
    ev = build_evidence()
    if a.evidence: print(ev); sys.exit()
    ids = sorted(PROMPTS) if a.all else [a.prompt] if a.prompt else []
    if not ids: ap.error("choose --prompt P1..P8, --all, --list or --evidence")
    os.makedirs(OUT, exist_ok=True)
    for pid in ids:
        p = make_prompt(pid, ev)
        if a.dry_run: print(p); continue
        print(f"[{pid}] {PROMPTS[pid][0]} -> {a.model} ...", flush=True)
        t0 = time.time(); ans = call_ollama(a.host, a.model, p)
        fn = os.path.join(OUT, f"{pid}_{a.model.replace(':', '-').replace('/', '_')}_{datetime.now().strftime('%Y%m%d-%H%M%S')}.md")
        with open(fn, "w") as f:
            f.write(f"<!-- model: {a.model} | prompt: {pid} | evidence_sha256: {hashlib.sha256(ev.encode()).hexdigest()[:16]} | "
                    f"generated: {datetime.now(timezone.utc).isoformat()} | seconds: {time.time()-t0:.0f} | STATUS: UNVERIFIED AI DRAFT -->\n\n{ans}\n")
        print("   saved", fn)
