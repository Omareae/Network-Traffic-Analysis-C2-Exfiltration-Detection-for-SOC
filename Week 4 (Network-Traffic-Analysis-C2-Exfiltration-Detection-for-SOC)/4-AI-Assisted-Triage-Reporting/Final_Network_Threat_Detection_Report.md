---
title: "Network Threat Detection Report – Lumma Stealer Infection on 10.1.21.58"
subtitle: "Network Traffic Analysis & C2/Exfiltration Detection for SOC – Final Report"
---

| | |
|---|---|
| **Incident** | Information-stealer (Lumma Stealer) infection with C2 communication and data exfiltration |
| **Affected host** | `10.1.21.58` – workstation `DESKTOP-ES9F3ML` (domain `win11office.com`) |
| **Activity window (UTC)** | 2026-01-27, 23:04:49 – 23:06:11 (capture covers 23:04:03 – 23:14:25) |
| **Severity** | **HIGH** |
| **Confidence** | High that the host is infected and exfiltrated data; Medium on *what* was stolen (traffic is encrypted) |
| **Evidence** | Zeek `conn/dns/ssl/http/smb` logs, Suricata `fast.log`, `suspicious_traffic.pcap`, Nmap lab capture |
| **Team** | See top-level `README.md` (names and roles to be confirmed by the team) |

# 1. Executive Summary

A Windows workstation was found communicating with servers linked to **Lumma Stealer**, a criminal information-stealing malware. About 15 MB of data was first downloaded from an attacker-controlled site, consistent with additional malicious software being delivered. The workstation then registered itself with the attacker's control server and, within roughly 20 seconds, **uploaded about 2.06 MB** of data to it over an encrypted connection. Malware of this type is known to collect saved browser data such as passwords and login sessions, so these should be treated as exposed; the network data alone cannot confirm exactly what was taken.

No spread to other computers was observed. The infection's starting point is not visible in the capture.

**Recommended now:** isolate the workstation; reset the user's passwords and sign out all active sessions; block the six malicious domains and their addresses (Section 7); rebuild the machine; deploy the detection rules supplied with this project.

# 2. Scope and Method

| Phase | Work | Output |
|---|---|---|
| Week 1 | Protocol review, Wireshark setup, baseline capture | Protocol map, filter cheat sheet, annotated PCAP, baseline summary |
| Week 2 | Protocol and anomaly analysis with Wireshark, Zeek, Suricata | Protocol report, 55 Suricata alerts reviewed (50 true / 5 false positive), IOC list, evidence |
| Week 3 | Nmap reconnaissance lab, C2/exfiltration/DGA/tunnelling detection, MITRE mapping | Detectors, Suricata rules, lab capture, reports |
| Week 4 | AI-assisted triage with a local LLM, manual validation, this report | Prompt library, verification tools, validated findings |

All headline numbers were re-derived from the raw logs by `validation/verify_findings.py` (**13 of 13 checks pass**).

# 3. Key Findings

| ID | Finding | Evidence | Confidence |
|---|---|---|---|
| F1 | Primary C2 is `whitepepper.su` (`153.92.1.49`); 16 TLS 1.3 sessions plus HTTP on port 80 | dns.log, ssl.log | High |
| F2 | HTTP `GET`/`POST /api/set_agent?id=…` registers the victim (Chrome then Edge profiles); POST bodies 8,023 B and 7,975 B | http.log | High |
| F3 | **Beaconing:** 7 connections with a median interval of **0.703 s** (variation 1.7 %), ≈970 B out / 2,235 B in | conn.log | High |
| F4 | **Exfiltration:** three uploads **253,261 + 387,597 + 1,419,610 = 2,060,468 B** to the C2 over the same TLS channel; server replies only 2,245 B each time | conn.log | High |
| F5 | **Staging:** ≈**15.2 MB** (15,185,976 B) downloaded from `arch.filemegahab4.sbs` in one session; 2.6 KB sent. The session's SNI is `cloudflare-ech.com` (Encrypted Client Hello), so the link to the domain rests on the DNS lookup for it, which returned this IP 81 ms before the TLS session started | conn.log, ssl.log, dns.log | Medium (volume/direction only) |
| F6 | Secondary infrastructure: `whooptm.cyou` (Lumma Stealer signatures), `holiday-forever.cc`, `communicationfirewall-security.cc` and `media.megafilehub4.lat` (158 KB sent to it). The last three are flagged only by abused-TLD heuristics and traffic volume | dns.log, ssl.log, conn.log, fast.log | Medium (High for `whooptm.cyou`) |
| F7 | Suricata: 55 alerts, 12 signatures; 50 true positives (Lumma, `.su`/`.cc` domains), 5 false positives | fast.log | High |
| F8 | **Not found:** DNS tunnelling, DGA, web shell, non-standard TCP destination ports. No lateral movement is visible in `conn.log` or the SMB logs, but DCE/RPC was not decoded (see Section 10) | dns.log, conn.log, smb_* | High (Medium for lateral movement) |
| F9 | SMB/LDAP/Kerberos/RPC traffic to the domain controller `10.1.21.2` looks consistent with normal client behaviour; DCE/RPC content (SAMR, LSA, directory replication) was not decoded | conn.log, smb_*.log | Medium |

# 4. Timeline (UTC, 2026-01-27)

| Time | Event |
|---|---|
| 23:04:49 | DNS for `media.megafilehub4.lat`; TLS session sends 158,274 B |
| 23:04:52 | DNS for `arch.filemegahab4.sbs`; 15.2 MB downloaded |
| 23:05:34 | `whooptm.cyou` contacted |
| 23:05:36 | `whitepepper.su` resolved (153.92.1.49) |
| 23:05:39 – 47 | HTTP `/api/set_agent` registration (Chrome, Edge) |
| 23:05:44 | **Upload 1** – 253,261 B |
| 23:05:54 | **Upload 2** – 387,597 B |
| 23:05:56 – 06:01 | **Beacon burst** – 7 connections at ≈0.7 s |
| 23:06:02 | **Upload 3** – 1,419,610 B |
| 23:06:06 – 11 | Secondary C2 `holiday-forever.cc`, `communicationfirewall-security.cc` contacted |

# 5. Technical Analysis

**C2 channel.** The host speaks plain HTTP to `whitepepper.su` for registration and TLS 1.3 (`TLS_AES_256_GCM_SHA384`, SNI `whitepepper.su`) for the main channel; no server certificate details are present in the logs. Three Suricata signatures tied to Lumma matched (domain in DNS, domain in TLS SNI, victim fingerprinting). VirusTotal flagged the extracted C2 URL as malicious by 20 of 93 vendors (Week 2).

**Beaconing.** The whole-session connection timing looks irregular (variation 104 %), but a burst of seven connections is almost perfectly regular (variation 1.7 %) and nearly identical in size. A detector that only tests the whole series misses this; the supplied detector searches for regular *runs* (score 88/100).

**Exfiltration.** All uploads go to the same address and port as the beacon, i.e. exfiltration *over the C2 channel*. Upload-to-download ratios were 113×, 173× and 632×. Contents are encrypted; the Chrome/Edge profiling requests and the malware family suggest browser data, which is an inference.

**Staging.** The 15.2 MB one-sided download is consistent with a second-stage payload. It cannot be confirmed without endpoint evidence.

**Domains.** None of the six domains is algorithmically generated. They are dictionary-word names on cheap or abused top-level domains (`.su .cc .cyou .lat .sbs`). Entropy-based DGA detection alone would have missed them (and would flag legitimate names such as `static.cloudflareinsights.com`), so TLD reputation is used as a second signal.

**Reconnaissance (lab).** The malicious capture contains no scanning, so Nmap was run against `127.0.0.1` with local services to build detection. The scanner produced 1,030 SYN packets with window 1024, NULL/Xmas/SYN+FIN+PSH+URG probes and NSE requests (`/nmaplowercheck`, `/HNAP1`, `/evox/about`). The detector and Suricata rules flagged all of them and stayed silent on the Lumma capture and benign baseline.

# 6. MITRE ATT&CK Mapping

| Tactic | Technique | Basis |
|---|---|---|
| Command and Control | T1071.001 Web Protocols; T1573 Encrypted Channel | Observed |
| Command and Control | T1105 Ingress Tool Transfer | Inferred (15.2 MB download) |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Observed |
| Credential Access | T1555.003 Credentials from Web Browsers | Inferred (malware family behaviour) |
| Reconnaissance / Discovery (lab) | T1595.001, T1595.002, T1592.002 (OS fingerprinting), T1046 | Observed in Nmap lab only |
| Command and Control | T1008 Fallback Channels | Inferred (further domains contacted after the primary C2) |

Checked and not present: T1071.004 DNS C2, T1048.003 DNS tunnelling, T1568.002 DGA, T1505.003 Web Shell, T1021.002 SMB lateral movement, T1571 non-standard port. Full table: `3-Recon-C2-Exfiltration-Detection/03_MITRE_ATTACK_Mapping.md`.

# 7. Indicators of Compromise

| Type | Value | Role |
|---|---|---|
| Host | `10.1.21.58` (`DESKTOP-ES9F3ML`) | Infected workstation |
| Domain / IP | `whitepepper.su` / `153.92.1.49` | Primary C2 and exfiltration |
| Domain / IP | `whooptm.cyou` / `62.72.32.156` | C2 |
| Domain / IP | `holiday-forever.cc` / `80.97.160.24` | Secondary C2 |
| Domain / IPs | `communicationfirewall-security.cc` / `104.21.9.36`, `172.67.141.109` | Secondary C2 |
| Domain / IPs | `media.megafilehub4.lat` / `104.21.48.156`, `172.67.154.67` | Staging / loader |
| Domain / IPs | `arch.filemegahab4.sbs` / `104.21.46.67`, `172.67.136.13` | Payload staging |
| URI | `/api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C&token=…` | Victim registration |

> **Caution:** several IPs are Cloudflare addresses (`104.21.x`, `172.67.x`) shared with legitimate sites. Block by **domain/SNI** first; blocking the IP alone can cause collateral damage.

# 8. Recommendations

**Immediate (0–24 h)**

1. Isolate `10.1.21.58` from the network; preserve memory and disk for forensics.
2. Reset the user's passwords (browser-saved ones included) and revoke sessions, tokens and MFA registrations; review sign-ins for that account on the domain controller and cloud services.
3. Block the six domains at DNS/proxy and the primary C2 IPs at the firewall; search historical DNS/proxy logs for other hosts that contacted them.
4. Deploy Suricata rules SID 9000010–9000012, 9000021–9000022, 9000030. Note that 9000030 (> 1 MB upload) catches only the 1,419,610 B upload; the uploads of 253,261 B and 387,597 B are caught by the Zeek logic in `detect_c2.py` (≥ 100 KB and ratio ≥ 20), so deploy both.

**Short term (1–2 weeks)**

5. Re-image the workstation after forensics; confirm no persistence elsewhere with an EDR sweep.
6. Identify the initial infection vector (email, download, malvertising) from endpoint, proxy and mail logs.
7. Add alerting for: regular connection bursts (`detect_c2.py` logic), uploads > 100 KB with ratio > 20× to new destinations, and DNS/TLS to abused TLDs.
8. Decode DCE/RPC (SAMR, LSA, directory replication) in the full 51,181-packet capture with the `samr`, `lsarpc` and `drsuapi` filters, and confirm that the workstation is not enumerating or replicating directory data.

**Longer term**

9. Restrict browser password storage and enforce phishing-resistant MFA so stolen credentials and cookies lose value.
10. Egress control: default-deny for uncategorised and newly registered domains; DNS filtering with reputation scoring.
11. Log TLS fingerprints (JA3/JA4) and certificates in Zeek to improve detection of encrypted C2.

**Detection tuning (known false positives).** Rule 9000020 (connection burst) fired on parallel browser connections to Google, and 9000030 (> 1 MB upload) on a browser upload to `userstylesapi.com` in the benign baseline. Keep both at medium confidence and correlate them with domain/TLD or intelligence matches before escalating.

# 9. AI-Assisted Workflow and Controls

A local LLM (Ollama) was used only as a drafting aid, never as a source of facts:

- **Input control:** the model receives a ≈6.5 KB evidence pack computed by code from the logs, not raw packets.
- **Guardrails:** the prompt forces the model to use only the evidence, quote exact values and label statements OBSERVED or INFERRED (`ai/prompt_library.md`).
- **Automatic check:** `ai/verify_ai_output.py` flags any IP, domain or number not found in the logs and any claim about things that are absent (tested on a synthetic sample: it caught a fake IP, a fake domain, a fake number and two false claims).
- **Human validation:** every AI statement is classified accepted/corrected/rejected in `validation/AI_Validation_Log.md`. All facts in this report come from `validation/verify_findings.py` (13/13 pass), not from model output.

**Run details.** Model `llama3.2:3b` (Q4_K_M, 3.2B parameters), Ollama 0.40.18, Ubuntu VM in VirtualBox (8 GB RAM, 4 CPUs), 2026-11-28. Prompts P1–P8 ran against the same evidence pack (SHA-256 `ddd207e77883bd1f`); P1 ran twice. Settings: temperature 0.1, context 8,192 tokens, 900 s timeout. Outputs are in `ai_outputs/`.

**Results of the validation** (`validation/AI_Validation_Log.md`):

| Measure | Result |
|---|---|
| AI statements reviewed | 49 |
| Accepted / corrected / rejected | 8 / 24 / 17 |
| Wrong or incomplete statements | 41 |
| Caught by the automated check | 3 of 41 (plus 1 false alarm) |
| Most common failures | wrong interpretation (8), invented ATT&CK techniques (8), missed findings (5), overclaims (5) |

- Numbers copied from the evidence pack were correct. The model changed one domain string (`accountcapabilities-pa.googleapis.com` became `account_capabilities-pa.googleapis.com`), and in P4 it attached the right number to the wrong claim.
- **P6 (MITRE ATT&CK):** all 8 technique mappings were wrong. **P7 (detection rules):** thresholds missed two of the three uploads, one rule had a logic error, and field names do not exist in Zeek or Suricata.
- **Repeatability:** the two P1 runs gave identical numbers but different closing sentences; the second added an unsupported HTTP claim. The first P6 attempt exceeded the 900 s timeout (cause not verified); the second finished in 125 s.
- All 49 statements were checked against the raw logs: the 17 rejected ones by hand (logs and attack.mitre.org, 2026-11-30), 29 corrected or accepted ones with a script (`validation/check_rows2.sh`), and the 3 judgement rows by hand (2026-12-01).
- The MITRE mapping, detection rules and findings in this report do not come from the Ollama outputs.

# 10. Limitations

- The traffic is encrypted; stolen-data content, and the payload received from the staging server, cannot be determined from network data.
- The initial infection vector is outside the capture window.
- `suspicious_traffic.pcap` in the repository holds 23,448 packets (86 s) while Week 2 describes 51,181 packets; Zeek logs cover 621 s. The PCAP appears trimmed and contains no DNS packets, so DNS findings rely on `dns.log`.
- Attribution to Lumma Stealer rests on Suricata signatures and VirusTotal results; no sample was analysed.
- DCE/RPC (SAMR, LSA, directory replication) is 17.4 % of the packets in the full capture and was not decoded, so statements about lateral movement are Medium confidence.
- The Ollama run used one 3B model on a CPU-only VM and a single evidence pack; its error rates do not apply to other models.
- The Nmap lab ran on loopback; OS-fingerprint guesses are unreliable there, and slow or distributed scans need longer or aggregated windows.

# Appendix – Repository Map

| Folder | Content |
|---|---|
| `1-Network-Fundamentals/` | Week 1 deliverables |
| `2-Protocol Analysis & Anomaly Identification/` | Logs, evidence, IOCs, protocol report |
| `3-Recon-C2-Exfiltration-Detection/` | Scan, C2/exfiltration and MITRE reports; detectors; Suricata rules; Nmap lab |
| `4-AI-Assisted-Triage-Reporting/` | This report, prompt library, Ollama and verification tools, validation |
