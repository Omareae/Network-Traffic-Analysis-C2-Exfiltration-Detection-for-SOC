# Week 3 – Deliverable 2: C2 & Exfiltration Analysis

**Case:** Lumma Stealer infection of workstation `10.1.21.58` (`DESKTOP-ES9F3ML`).
**Evidence:** Zeek logs (`conn`, `dns`, `ssl`, `http`, `smb_*`), Suricata `fast.log`, `suspicious_traffic.pcap`.
**All times UTC, 2026-01-27** (log timestamps). Capture window in the logs: 23:04:03 – 23:14:25 (621 s).
Everything below was re-computed from the raw logs by `detection/detect_c2.py` (`results/c2_detection_results.txt`).

## 1. Timeline
| Time | Event | Evidence |
|---|---|---|
| 23:04:49 | DNS for `media.megafilehub4.lat` and `hiyter.com`; TLS session to `104.21.48.156:443`, **158,274 B out / 43,022 B in** | dns.log, conn.log |
| 23:04:52 | DNS for `arch.filemegahab4.sbs`; TLS session to `104.21.46.67:443`, **15,185,976 B (≈15.2 MB) in / 2,583 B out** | dns.log, conn.log |
| 23:05:34 | DNS + TLS to `whooptm.cyou` (`62.72.32.156`) | dns.log, ssl.log |
| 23:05:36 | DNS for **`whitepepper.su`** (`153.92.1.49`) – primary C2 | dns.log |
| 23:05:39 – 23:05:47 | HTTP `GET`/`POST /api/set_agent?id=3BF67EC0…` (Chrome profile, then Edge); POST bodies **8,023 B** and **7,975 B** | http.log |
| 23:05:44 | **Upload #1: 253,261 B** over TLS to C2 | conn.log |
| 23:05:54 | **Upload #2: 387,597 B** | conn.log |
| 23:05:56 – 23:06:01 | **Beacon burst:** 7 TLS connections, ≈0.70 s apart | conn.log, ssl.log |
| 23:06:02 | **Upload #3: 1,419,610 B** | conn.log |
| 23:06:06 | DNS + TLS to `holiday-forever.cc` (`80.97.160.24`), 114,938 B in | dns.log, conn.log |
| 23:06:10 – 11 | DNS + TLS to `communicationfirewall-security.cc` (`104.21.9.36`), 97,009 + 31,451 B in | dns.log, conn.log |

## 2. C2 beaconing
`detect_c2.py` finds one beaconing candidate (score 88/100):

| Metric | Value |
|---|---|
| Flow | `10.1.21.58` → `153.92.1.49:443` (`whitepepper.su`) |
| Beacon burst | 7 connections, 23:05:56.874 – 23:06:01.108 |
| Median interval | **0.703 s**, coefficient of variation **0.017** (extremely regular) |
| Payload size | ≈970 B out / ≈2,235 B in; 86 % of the run has identical size |
| Whole session | 18 connections, interval CV **1.04** (irregular overall) |

**Why a naive detector would miss it:** over the whole session the timing looks random (CV > 1) because the beacon is a short burst surrounded by upload sessions. The detector therefore searches for the longest **run** of near-constant intervals instead of testing the whole series.

Other regular-looking destinations (Google 17 conns, LDAP to the DC 18 conns) were **not** flagged: their runs are not regular enough.

## 3. Exfiltration
| # | Time | Bytes out | Bytes in | Ratio |
|---|---|---:|---:|---:|
| 1 | 23:05:44 | 253,261 | 2,245 | 113× |
| 2 | 23:05:54 | 387,597 | 2,245 | 173× |
| 3 | 23:06:02 | 1,419,610 | 2,245 | 632× |
| | **Total** | **2,060,468 (≈2.06 MB)** | | |

All three go to the same IP/domain as the beacon, over **TLS 1.3 on port 443**, i.e. exfiltration **over the C2 channel** (not a separate channel). The server reply is always 2,245 B (a small acknowledgement) – a one-way upload pattern. Cumulative upload to `153.92.1.49` over all connections: 2,097,857 B (includes ≈37 KB of HTTP/other sessions).
Contents are encrypted, so *what* was stolen cannot be stated from the network alone; the Lumma family is known to target browser data, which fits the Chrome/Edge profiling requests, but this is an inference.

## 4. Payload staging (new finding vs. Week 2 report)
`arch.filemegahab4.sbs` delivered **≈15.2 MB to the host in a single TLS session** while the host sent only 2.6 KB. This one-sided download is **consistent with a second-stage payload download** (cannot be confirmed without endpoint evidence). `media.megafilehub4.lat` was the opposite direction (158 KB out), consistent with an initial check-in/loader interaction.

## 5. DGA analysis
`detect_c2.py` scores domains by entropy, vowel ratio, digits, consonant runs and TLD.
- **No classic algorithmically-generated (DGA) domains were found.** The malicious names are built from dictionary words (`white-pepper`, `holiday-forever`, `communicationfirewall-security`) and have low random-character entropy.
- All six were nevertheless flagged by the **abused-TLD** signal (`.su`, `.cc`, `.cyou`, `.lat`, `.sbs`). `communicationfirewall-security.cc` scored highest (45) for its long label plus TLD.
- Lesson: entropy-only DGA detection would have missed this campaign and wrongly flagged `static.cloudflareinsights.com`; this is why the detector requires a second signal.

## 6. DNS tunnelling
No TXT/NULL queries, no labels > 50 chars, no subdomain floods (236 DNS records; longest names are legitimate AD SRV lookups). **DNS tunnelling is not present.** The detector's tunnelling logic was validated on a synthetic DNS PCAP and unit tests (`tests_detectors.py`, 8/8 pass; `results/suricata_validation_extra.txt`).

## 7. Web shell traffic
**Not observed.** No inbound HTTP requests to internal servers, and no `cmd=`/`exec` style parameters. The only HTTP C2 pattern is the *outbound* `/api/set_agent` registration. Indicators to hunt for if a web shell is suspected: POSTs with command-like parameters to a single script, tiny requests with variable-size responses, uploads to unusual file extensions, a web-server process spawning shells (endpoint data needed).

## 8. Internal activity judged benign
SMB `10.1.21.58 ↔ 10.1.21.2` (1.78 MB / 1.59 MB, shares `IPC$` and `Shared`), LDAP 389, Kerberos 88 and RPC 135 are normal domain-client traffic; no lateral-movement indicators (no new SMB hosts, no file writes).

## 9. Data-quality notes
- The `suspicious_traffic.pcap` in the repo (about 20 MB, not included in the transfer ZIP) has **23,448 packets / 86 s**, while the Week 2 README describes 51,181 packets / 26.4 MB and a PCAP named `2026-01-31-traffic-analysis-exercise.pcap`. The Zeek logs span 621 s. The PCAP in the repo appears to be a trimmed copy; the README should say so.
- The evidence PCAP contains **no DNS packets**, so DNS findings come from `dns.log` only.
