#!/usr/bin/env python3
"""
verify_ai_output.py - first-pass fact-check of an LLM draft against the raw logs (Week 4).

Checks
  IP      every IPv4 in the AI text must exist in conn/dns/ssl/http logs
  DOMAIN  every domain-like token must exist in dns/ssl/http logs
  NUMBER  every number >= 1000 must appear as a field value in the logs or in the evidence pack
  CLAIM   statements about things we KNOW are absent (DNS tunnelling, DGA, web shell, lateral movement)
          are flagged unless the sentence is clearly negated
Anything flagged is NOT necessarily wrong - it must be reviewed by a human. Passing this check does NOT prove
the text is correct (wrong interpretation of correct numbers is still possible).

Usage: python3 verify_ai_output.py ai_outputs/P1_xxx.md [--md report.md]
"""
import os, re, sys, importlib.util, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("t", os.path.join(HERE, "ollama_triage.py")); t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
d = t.d

def load_truth():
    ips, doms, nums = set(), set(), set()
    for f in ("conn.log", "dns.log", "ssl.log", "http.log"):
        for r in d.zeek(os.path.join(t.LOGDIR, f)):
            for k, v in r.items():
                for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", v): ips.add(ip)
                if k in ("query", "server_name", "host"): doms.add(v.lower().rstrip("."))
                if k == "answers":
                    for a in v.split(","): doms.add(a.lower().rstrip("."))
                if re.fullmatch(r"\d+(\.\d+)?", v) and float(v) >= 1000: nums.add(int(float(v)))
    ev = t.build_evidence()
    for n in re.findall(r"\b\d{4,}\b", ev): nums.add(int(n))
    return ips, doms, nums

NEG = re.compile(r"\b(no|not|none|without|absent|did not|isn't|wasn't|nothing|never)\b", re.I)
CLAIMS = {"dns tunnel": "DNS tunnelling (not present)", "dga": "DGA (not present)", "web shell": "web shell (not present)",
          "webshell": "web shell (not present)", "lateral movement": "lateral movement (not present)", "laterally": "lateral movement (not present)", "ransomware": "ransomware (no evidence)"}

def check(text):
    ips, doms, nums = load_truth(); rows = []
    for ip in sorted(set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))):
        rows.append(("IP", ip, "OK" if ip in ips else "NOT IN LOGS - possible hallucination"))
    for dm in sorted(set(re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", text.lower()))):
        if re.fullmatch(r"\d+(\.\d+)+", dm) or dm.endswith((".md", ".py", ".log", ".json", ".csv", ".pcap", ".txt")): continue
        ok = any(dm == x or x.endswith("." + dm) or dm.endswith("." + x) for x in doms)
        rows.append(("DOMAIN", dm, "OK" if ok else "NOT IN LOGS - possible hallucination"))
    for n in sorted({int(x.replace(",", "")) for x in re.findall(r"\b\d{1,3}(?:,\d{3})+\b|\b\d{4,}\b", text) if not re.fullmatch(r"(19|20)\d\d", x)}):
        rows.append(("NUMBER", f"{n:,}", "OK" if n in nums else "NOT FOUND as a field value / in evidence (check arithmetic or rounding)"))
    for sent in re.split(r"(?<=[.!?\n])\s+", text):
        for k, label in CLAIMS.items():
            if re.search(rf"\b{k}", sent, re.I) and not NEG.search(sent):
                rows.append(("CLAIM", label, "REVIEW: sentence asserts it -> \"" + sent.strip()[:90] + "\""))
    return rows

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("file"); ap.add_argument("--md")
    a = ap.parse_args(); text = open(a.file, errors="ignore").read()
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    rows = check(text); bad = [r for r in rows if not r[2].startswith("OK")]
    out = [f"# Automated fact-check: {os.path.basename(a.file)}", "", f"Checked {len(rows)} items - **{len(bad)} need human review**", "",
           "| Type | Item | Result |", "|---|---|---|"] + [f"| {r[0]} | `{r[1]}` | {r[2]} |" for r in rows]
    print("\n".join(out))
    if a.md: open(a.md, "w").write("\n".join(out) + "\n")
    sys.exit(1 if bad else 0)
