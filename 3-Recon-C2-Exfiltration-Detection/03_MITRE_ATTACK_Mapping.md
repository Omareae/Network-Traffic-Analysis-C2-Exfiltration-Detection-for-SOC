# Week 3 – Deliverable 3: MITRE ATT&CK Mapping

Each row is tagged **Observed** (directly visible in the packets/logs), **Observed (lab)** (seen in the Nmap lab, not in the Lumma case) or **Inferred** (follows from signatures or known malware behaviour, not directly provable from network data). Machine-readable copy: `mitre_attack_mapping.csv`.

## Reconnaissance (TA0043) and Discovery (TA0007) – Nmap lab
Note: T1082 (System Information Discovery) describes discovery on a compromised host, so remote OS fingerprinting with Nmap is mapped to T1592.002 instead. T1595.001 is the closest Reconnaissance technique for port scanning; T1046 is the Discovery technique for service enumeration. The detector output (`results/scan_detection_lab.*`), `detect_scan.py` and Suricata rule 9000004 still carry the older T1082 label; they are left unchanged because the recorded tool output must not be edited. Re-run `detect_scan.py` (needs `scapy`) after changing the label if you want them to match.

| ID | Technique | Evidence | Confidence |
|---|---|---|---|
| T1595.001 | Active Scanning: Scanning IP Blocks | 1,030 SYN with window 1024 to 1,024 ports in <1 s | Observed (lab) |
| T1595.002 | Active Scanning: Vulnerability Scanning | NSE probes `/nmaplowercheck`, `/HNAP1`, `/evox/about`, UA `Nmap Scripting Engine` | Observed (lab) |
| T1046 | Network Service Discovery | `-sV` banners: ProFTPD 1.3.5, OpenSSH 8.9p1, http.server | Observed (lab) |
| T1592.002 | Gather Victim Host Information: Software (OS fingerprinting) | NULL / SYN+FIN+PSH+URG / ECN OS-fingerprint probes | Observed (lab) |

## Command and Control (TA0011) – Lumma case
| ID | Technique | Evidence | Confidence |
|---|---|---|---|
| T1071.001 | Web Protocols | `GET/POST /api/set_agent?id=…` over HTTP/80 and TLS/443 to `whitepepper.su` | Observed |
| T1573 | Encrypted Channel | TLS 1.3 `TLS_AES_256_GCM_SHA384`, 16 sessions | Observed |
| T1071.001 (pattern) | Beaconing over web protocols (beaconing is a behaviour, not a separate technique) | 7 connections, median 0.703 s, CV 0.017, ≈970 B out / 2,235 B in | Observed |
| T1008 | Fallback Channels | Contact with four further domains after the primary C2 (`whooptm.cyou`, `holiday-forever.cc`, `communicationfirewall-security.cc`, `media.megafilehub4.lat`) | **Inferred** |
| T1105 | Ingress Tool Transfer | ≈15.2 MB inbound from `arch.filemegahab4.sbs` (2.6 KB out) | **Inferred** – volume/direction only |

## Exfiltration (TA0010)
| ID | Technique | Evidence | Confidence |
|---|---|---|---|
| T1041 | Exfiltration Over C2 Channel | 253,261 + 387,597 + 1,419,610 = **2,060,468 B** to the same C2 IP/port as the beacon | Observed |

## Other (context)
| ID | Technique | Evidence | Confidence |
|---|---|---|---|
| T1555.003 | Credentials from Web Browsers | Chrome/Edge profiling requests + Suricata "Lumma Stealer Victim Fingerprinting"; payload encrypted | **Inferred** |
| T1583.001 | Acquire Infrastructure: Domains | Six domains on abused TLDs (`.su .cc .cyou .lat .sbs`) | **Inferred** (adversary side) |

## Techniques checked and **not** found
| Technique | Result |
|---|---|
| T1071.004 DNS C2 / T1048.003 DNS tunnelling | No TXT/NULL, no long labels, no subdomain floods |
| T1568.002 Domain Generation Algorithms | No algorithmic names; dictionary-word domains instead |
| T1505.003 Web Shell | No inbound HTTP to internal servers |
| T1021.002 SMB lateral movement | SMB limited to the DC; no new hosts or file drops |
| T1571 Non-standard port | Only ports 53/80/88/135/389/443/445/5228/49668 |

## Kill-chain view (observed portion)
`Staging download (15.2 MB) → C2 registration (HTTP set_agent) → beaconing (0.7 s) → exfiltration (2.06 MB, 3 uploads) → fallback C2 domains`
The initial access vector is **not visible** in the supplied capture (it starts after infection).
