# Network Traffic Analysis & C2/Exfiltration Detection for SOC

Graduation project, Digital Egypt Pioneers Initiative, cybersecurity track. Booklet **Project 1**.
A SOC-style investigation of a Lumma Stealer infection from network evidence: protocol analysis, C2 beaconing and exfiltration detection, MITRE ATT&CK mapping, and AI-assisted triage with human validation.

## Headline result
Workstation `10.1.21.58` (`DESKTOP-ES9F3ML`) was infected with Lumma Stealer. About 15.2 MB was downloaded from `arch.filemegahab4.sbs`, the host registered with the C2 `whitepepper.su` (`153.92.1.49`), sent a beacon burst (7 connections, 0.703 s apart), and uploaded **2,060,468 B** in 3 TLS sessions. Suricata raised 55 alerts (50 true positives, 5 false positives). No DNS tunnelling, DGA, web shell or lateral movement was found. Full report: `4-AI-Assisted-Triage-Reporting/Final_Network_Threat_Detection_Report.pdf`.

## 1. Team and task division (required by the booklet)
The booklet requires 4 to 6 students, a task division reported to the instructor, and each member presenting their own tasks.

> **NEEDS TEAM INPUT.** The names below were copied from the READMEs in the package. The package has two different lists (6 names in the original repo README, 3 names in the Week 3 and 4 README and report). Please confirm the final list, correct the spelling, and fill the roles. Nothing about who did what was in the package, so no roles are assumed.

| # | Name (as found in the package) | Role / tasks (fill in) | Weeks owned (fill in) |
|---|---|---|---|
| 1 | Omar Khalid (also written "Omar Eid Abdelrhman Abdelhafez" in the Week 3 and 4 files; confirm which is correct) | `[TBD]` | `[TBD]` |
| 2 | Mina Wallim | `[TBD]` | `[TBD]` |
| 3 | Mohamed Halil | `[TBD]` | `[TBD]` |
| 4 | Mohamed Dahi | `[TBD]` | `[TBD]` |
| 5 | Ziad Hatem Osama Mahmoud | `[TBD]` | `[TBD]` |
| 6 | Adham Khalid Embaby Ali | `[TBD]` | `[TBD]` |

Suggested role labels to choose from (suggestion only): Network capture and baseline (W1), Protocol and Zeek/Suricata analysis (W2), Detection engineering and MITRE mapping (W3), AI triage and validation (W4), Final report, Presentation and demo.
Instructor deadlines from the booklet: team formed within 1 week of the announcement, task division sent within 2 weeks.

## 2. Objectives and tools
Understand protocols; capture and analyse traffic (Wireshark); find anomalies (Zeek, Suricata); detect C2 beaconing, DGA, tunnelling and exfiltration; detect Nmap reconnaissance; map to MITRE ATT&CK; use a local LLM (Ollama) for drafts and validate every statement by hand.

| Tool | Purpose |
|---|---|
| Wireshark | Capture and packet analysis |
| Zeek | Network logs (`conn`, `dns`, `http`, `ssl`, `smb_*`) |
| Suricata | IDS alerts (`fast.log`) and custom rules |
| Nmap | Reconnaissance lab on loopback |
| Python 3 | Detectors, verification scripts (`scapy` only for the scan detector) |
| Ollama (`llama3.2:3b`) | AI-assisted drafts |
| MITRE ATT&CK | Technique mapping |

## 3. Structure
```
Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC/
├── README.md                                   (this file)
├── CHANGELOG.md                                what was fixed or added in each week
├── 1-Network-Fundamentals/                     Week 1
├── 2-Protocol Analysis & Anomaly Identification/   Week 2
├── 3-Recon-C2-Exfiltration-Detection/          Week 3
└── 4-AI-Assisted-Triage-Reporting/             Week 4
```

## 4. Deliverables mapped to the booklet

| Week | Booklet deliverable | Where | Status |
|---|---|---|---|
| 1 | Network protocol map | `1-Network-Fundamentals/01_Network_Protocol_Map.pdf` | Done |
| 1 | Wireshark filter cheat sheet | `1-Network-Fundamentals/02_Wireshark_Filter_Cheat_Sheet.pdf` | Done |
| 1 | Annotated PCAP | `1-Network-Fundamentals/03_Annotated_PCAP/` (analysis PDF, `file_transfer_http.pcapng`, `uu.pcapng`, `baseline_traffic.pcapng`) | Done; baseline PCAP must be added back; screenshot of `uu.pcapng` needed |
| 1 | Baseline traffic summary | `1-Network-Fundamentals/04_Baseline_Traffic_Summary.pdf` | Done except the top-5 conversations table (needs the baseline PCAP) |
| 2 | Protocol analysis report | `2-Protocol Analysis & Anomaly Identification/README.md` (sections 1, 2) | Done |
| 2 | Suspicious traffic findings | same file, section 2 | Done |
| 2 | Zeek/Suricata alert review | same file, section 3; `Logs/` | Done |
| 2 | IOC list | same file, section 5; `IOCs/iocs.csv` | Done |
| 2 | PCAP evidence | `Evidence/screenshots/`, `Evidence/suspicious_traffic.pcap` | Screenshots done; PCAP must be added back |
| 3 | Scan detection report | `3-Recon-C2-Exfiltration-Detection/01_Scan_Detection_Report.md` | Done (loopback Nmap lab) |
| 3 | C2/exfiltration analysis | `02_C2_Exfiltration_Analysis.md` | Done |
| 3 | MITRE ATT&CK mapping | `03_MITRE_ATTACK_Mapping.md`, `mitre_attack_mapping.csv` | Done |
| 3 | Detection logic (beaconing/exfiltration) | `04_Detection_Logic.md`, `detection/` | Done |
| 4 | Final Network Threat Detection Report | `4-AI-Assisted-Triage-Reporting/Final_Network_Threat_Detection_Report.pdf` | Done |
| 4 | AI prompt library | `ai/prompt_library.md` | Done |
| 4 | Human-validated findings | `validation/` (`AI_Validation_Log.md`, `verify_findings.py`) | Done |
| 4 | Executive summary | Report section 1 | Done |
| 4 | Remediation / detection recommendations | Report section 8 | Done |

## 5. Files to add back (removed for size)
| File | Destination |
|---|---|
| `baseline_traffic.pcapng` (31 MB) | `1-Network-Fundamentals/03_Annotated_PCAP/baseline_traffic.pcapng` |
| `suspicious_traffic.pcap` (20 MB) | `2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap` |

Each destination folder has a `.PLACEHOLDER.txt` file; delete it after copying the real file.

## 6. How to reproduce
Keep the folder structure; the scripts use relative paths.
```bash
# Week 2: Zeek/Suricata logs are already in Logs/. To regenerate them from the PCAP:
zeek -C -r "2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap"
suricata -r "2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap" -l out/

# Week 3
cd 3-Recon-C2-Exfiltration-Detection
python3 detection/detect_c2.py "../2-Protocol Analysis & Anomaly Identification/Logs"   # beacon, exfil, DGA, tunnelling
python3 tests_detectors.py                                                              # 8/8 checks
pip install scapy && python3 detection/detect_scan.py lab/nmap_scan_lab.pcap            # Nmap scan detection

# Week 4
cd ../4-AI-Assisted-Triage-Reporting
python3 validation/verify_findings.py        # 13/13 checks against the raw logs
ollama pull llama3.2:3b && python3 ai/ollama_triage.py --all --model llama3.2:3b
python3 ai/verify_ai_output.py ai_outputs/<file>.md
```
Note: the logs were produced from the full original exercise capture (51,181 packets), while the PCAP kept in the repo is a trimmed copy (23,448 packets). Regenerating Zeek logs from the trimmed PCAP will give different totals.

## 7. Open items (need real evidence or a decision)
1. Final team list, spelling and roles (section 1).
2. Add the two PCAP files back and record the SHA-256 of `suspicious_traffic.pcap`.
3. Top-5 conversations table in the Week 1 baseline summary.
4. Screenshot of `uu.pcapng` (Week 1), optional screenshots of the Nmap lab and detector output (Week 3).
5. Confirm that `suspicious_traffic.pcap` is the trimmed copy of the original exercise capture.
6. Date of the VirusTotal check (Week 2 screenshot 06).

## 8. Honesty notes
- Detection results for Week 3 come from the team's own loopback Nmap lab and one synthetic DNS PCAP (labelled synthetic). The Lumma capture has no scanning.
- Network data cannot show what was stolen or what the 15.2 MB payload was; these points are marked as inferred.
- AI output was used only for drafts. 41 of 49 reviewed AI statements were wrong or incomplete, and none of them is used in the report.
