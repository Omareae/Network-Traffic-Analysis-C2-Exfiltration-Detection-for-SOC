# Week 3 – Deliverable 4: Detection Logic for Beaconing / Exfiltration

All code is in `detection/`. Pure Python (`detect_c2.py` uses only the standard library; `detect_scan.py` needs `scapy`). Rules: `custom.rules` (Suricata 7).

## 1. Beaconing – `detect_c2.py` → `beaconing()`
**Logic:** group external connections by (src, dst, dst-port); find the longest run of ≥ 5 consecutive connections whose gaps stay within ±15 % of the run's median; add confidence when payload sizes are near-identical and when the domain uses a risky TLD.

| Parameter | Default | Meaning |
|---|---|---|
| `MIN_RUN` | 5 | minimum connections in a run |
| `TOL` | 0.15 | allowed deviation from median interval |
| `SIZE_CV` | 0.10 | payload-size regularity |

Score = 40 + 3×run length (max 30) + 20 (same size) + 10 (risky TLD), capped at 100.
**Result on the case:** score 88 for `whitepepper.su`; Google/LDAP not flagged.
**Why run-based:** a whole-series jitter test gives CV 1.04 on this case (missed); the run-based test gives CV 0.017.

## 2. Exfiltration – `exfil()`
Flag any session to an external IP with `orig_bytes ≥ 100 KB` and `orig/resp ≥ 20`, and any destination with ≥ 1 MB cumulative upload. **Result:** the 3 uploads (113×, 173×, 632×) and 2.1 MB cumulative.

## 3. DGA – `dga_and_tunnel()`
`DGA-like` = entropy ≥ 3.6 **and** length ≥ 10 **and** one of (vowels < 20 % or > 55 %, digits > 25 %, ≥ 6-consonant run). Abused TLD adds 30; long label adds 15; only scores ≥ 30 are reported. Entropy alone was rejected after it flagged `static.cloudflareinsights.com`.

## 4. DNS tunnelling
TXT/NULL queries, labels ≥ 50 chars, ≥ 20 unique subdomains of one base domain (excluding Microsoft/Google).

## 5. Scan detection – `detect_scan.py`
Sliding window (10 s, ≥ 20 distinct ports) + Nmap fingerprints (SYN window 1024, NULL/Xmas/SYN+FIN+PSH+URG/ECN, NSE URIs).

## 6. Suricata rules (`custom.rules`)
| SID | Detects | Fired on |
|---|---|---|
| 9000001-9000004 | SYN scan, NULL, Xmas, SYN+FIN+PSH+URG | Nmap lab |
| 9000005-9000007 | Nmap NSE/-sV HTTP probes | Nmap lab |
| 9000010 | TLS SNI of the six IOC domains | Lumma PCAP (21) |
| 9000011 | DNS query for IOC domains | synthetic DNS PCAP (2) – evidence PCAP has no DNS |
| 9000012 | `/api/set_agent?id=&token=` | Lumma PCAP (4) |
| 9000020 | burst of ≥ 6 SYN to one external host in 8 s (beacon burst) | Lumma PCAP (2) |
| 9000021-9000022 | TLS/DNS to abused TLDs | Lumma PCAP / synthetic DNS |
| 9000030 | > 1 MB uploaded in one TCP flow | Lumma PCAP (1) |
| 9000031-9000032 | DNS query flood, ≥ 50-char label | synthetic DNS PCAP |

## 7. Validation summary
| Test | Result |
|---|---|
| Rule syntax (`suricata -T`) | OK |
| Lumma PCAP | 29 alerts across 5 rules (`results/suricata_validation.txt`) |
| Nmap lab | 12 alerts across 8 rules |
| Unit tests with synthetic Zeek logs (`tests_detectors.py`) | 8/8 pass: jittered 60 s beacon detected, random browsing not flagged, 5 MB upload flagged, random-letter and alphanumeric domains flagged, legit domains not flagged, TXT/long-label/subdomain flood flagged |
| False-positive check on benign baseline (`baseline_traffic.pcapng`, 32k packets) | **3 alerts, all benign** – see §8 |

## 8. Known false positives and tuning
| Rule | Benign trigger seen | Tuning |
|---|---|---|
| 9000020 (beacon burst) | Browser opening parallel connections to Google (`192.178.204.x`) | Allow-list Google/Microsoft/CDN ranges; require same-size connections; treat as *medium* confidence and correlate with 9000010/9000021 |
| 9000030 (>1 MB upload) | Browser upload to `userstylesapi.com` (`52.11.117.154`) | Allow-list known SaaS; add a destination-age/reputation check; alert only when no prior history for destination |
| 9000020 in the Nmap lab | Nmap probing port 8080 looks like a burst | Expected; correlate with scan rules |

## 9. Limitations
- Encrypted traffic: detection relies on metadata (timing, size, SNI), not content.
- A beacon with large random jitter (> ±15 %) or a long sleep (minutes–hours) needs a longer window and a looser `TOL`.
- Domain TLD lists age; keep them fed from threat intel.
