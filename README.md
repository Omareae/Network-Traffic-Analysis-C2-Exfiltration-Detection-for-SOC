# Network Traffic Analysis & C2/Exfiltration Detection for SOC

Graduation project, Digital Egypt Pioneers Initiative, cybersecurity track. Booklet **Project 1**.
A SOC-style investigation of a Lumma Stealer infection from network evidence: protocol analysis, C2 beaconing and exfiltration detection, MITRE ATT&CK mapping, and AI-assisted triage with human validation.

## Headline result
Workstation `10.1.21.58` (`DESKTOP-ES9F3ML`) was infected with Lumma Stealer. About 15.2 MB was downloaded from `arch.filemegahab4.sbs`, the host registered with the C2 `whitepepper.su` (`153.92.1.49`), sent a beacon burst (7 connections, 0.703 s apart), and uploaded **2,060,468 B** in 3 TLS sessions. Suricata raised 55 alerts (50 true positives, 5 false positives). No DNS tunnelling, DGA, web shell or lateral movement was found. Full report: `4-AI-Assisted-Triage-Reporting/Final_Network_Threat_Detection_Report.pdf`.

## 1. Team and task division

| # | Member | Role / tasks | Weeks owned |
|---|---|---|---|
| 1 | Omar Khaled | Team Leader. Project overview and introduction | Overview and Introduction |
| 2 | Mina Wallim | Network capture and baseline | Week 1 |
| 3 | Mohamed Halil | Protocol and Zeek/Suricata analysis | Week 2 |
| 4 | Mohamed Dahe | Recon, C2 and exfiltration detection, MITRE mapping | Week 3 |
| 5 | Adham Khalid Embaby Ali | Recon, C2 and exfiltration detection, MITRE mapping | Week 3 |
| 6 | Ziad Hatem Osama Mahmoud | AI triage, validation and final report | Week 4 |

Each member presents their own tasks. Instructor deadlines from the booklet: team formed within 1 week of the announcement, task division sent within 2 weeks.

## 2. Objectives and tools
Understand protocols; capture and analyse traffic (Wireshark); find anomalies (Zeek, Suricata); detect C2 beaconing, DGA, tunnelling and exfiltration; detect Nmap reconnaissance; map to MITRE ATT&CK; use a local LLM (Ollama) for drafts and validate every statement by hand.

| Tool | Purpose |
|---|---|
| Wireshark | Capture and packet analysis |
| Zeek | Network logs (conn, dns, http, ssl, smb_*) |
| Suricata | IDS alerts (fast.log) and custom rules |
| Nmap | Reconnaissance lab on loopback |
| Python 3 | Detectors, verification scripts (scapy only for the scan detector) |
| Ollama (llama3.2:3b) | AI-assisted drafts |
| MITRE ATT&CK | Technique mapping |

## 3. Structure
```
Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC/
├── README.md
├── CHANGELOG.md
├── 1-Network-Fundamentals/                         Week 1 (Mina Wallim)
├── 2-Protocol Analysis & Anomaly Identification/   Week 2 (Mohamed Halil)
├── 3-Recon-C2-Exfiltration-Detection/              Week 3 (Mohamed Dahe, Adham)
└── 4-AI-Assisted-Triage-Reporting/                 Week 4 (Ziad Hatem)
```

## 4. Deliverables mapped to the booklet

| Week | Owner | Booklet deliverable | Where | Status |
|---|---|---|---|---|
| 1 | Mina | Network protocol map | 1-Network-Fundamentals/01_Network_Protocol_Map.pdf | Done |
| 1 | Mina | Wireshark filter cheat sheet | 1-Network-Fundamentals/02_Wireshark_Filter_Cheat_Sheet.pdf | Done |
| 1 | Mina | Annotated PCAP | 1-Network-Fundamentals/03_Annotated_PCAP/ | Done; baseline PCAP must be added back; screenshot of uu.pcapng needed |
| 1 | Mina | Baseline traffic summary | 1-Network-Fundamentals/04_Baseline_Traffic_Summary.pdf | Done except top-5 conversations table |
| 2 | Mohamed Halil | Protocol analysis report | 2-.../README.md (sections 1, 2) | Done |
| 2 | Mohamed Halil | Suspicious traffic findings | same file, section 2 | Done |
| 2 | Mohamed Halil | Zeek/Suricata alert review | same file, section 3; Logs/ | Done |
| 2 | Mohamed Halil | IOC list | same file, section 5; IOCs/iocs.csv | Done |
| 2 | Mohamed Halil | PCAP evidence | Evidence/ | Screenshots done; PCAP must be added back |
| 3 | Mohamed Dahe, Adham | Scan detection report | 3-.../01_Scan_Detection_Report.md | Done |
| 3 | Mohamed Dahe, Adham | C2/exfiltration analysis | 02_C2_Exfiltration_Analysis.md | Done |
| 3 | Mohamed Dahe, Adham | MITRE ATT&CK mapping | 03_MITRE_ATTACK_Mapping.md, mitre_attack_mapping.csv | Done |
| 3 | Mohamed Dahe, Adham | Detection logic | 04_Detection_Logic.md, detection/ | Done |
| 4 | Ziad Hatem | Final Network Threat Detection Report | 4-.../Final_Network_Threat_Detection_Report.pdf | Done |
| 4 | Ziad Hatem | AI prompt library | ai/prompt_library.md | Done |
| 4 | Ziad Hatem | Human-validated findings | validation/ | Done |
| 4 | Ziad Hatem | Executive summary | Report section 1 | Done |
| 4 | Ziad Hatem | Remediation recommendations | Report section 8 | Done |

## 5. Files to add back (removed for size)
| File | Destination |
|---|---|
| baseline_traffic.pcapng (31 MB) | 1-Network-Fundamentals/03_Annotated_PCAP/baseline_traffic.pcapng |
| suspicious_traffic.pcap (20 MB) | 2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap |

Each destination folder has a `.PLACEHOLDER.txt` file; delete it after copying the real file.

## 6. How to reproduce
Keep the folder structure; the scripts use relative paths.
```bash
# Week 2
zeek -C -r "2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap"
suricata -r "2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap" -l out/

# Week 3
cd 3-Recon-C2-Exfiltration-Detection
python3 detection/detect_c2.py "../2-Protocol Analysis & Anomaly Identification/Logs"
python3 tests_detectors.py
pip install scapy && python3 detection/detect_scan.py lab/nmap_scan_lab.pcap

# Week 4
cd ../4-AI-Assisted-Triage-Reporting
python3 validation/verify_findings.py
ollama pull llama3.2:3b && python3 ai/ollama_triage.py --all --model llama3.2:3b
python3 ai/verify_ai_output.py ai_outputs/<file>.md
```
Note: the logs were produced from the full original exercise capture (51,181 packets), while the PCAP kept in the repo is a trimmed copy (23,448 packets). Regenerating Zeek logs from it will give different totals.

## 7. Open items (need real evidence)
1. Add the two PCAP files back and record the SHA-256 of suspicious_traffic.pcap.
2. Top-5 conversations table in the Week 1 baseline summary.
3. Screenshot of uu.pcapng (Week 1), optional screenshots of the Nmap lab and detector output (Week 3).
4. Confirm that suspicious_traffic.pcap is the trimmed copy of the original exercise capture.
5. Date of the VirusTotal check (Week 2 screenshot 06).

## 8. Honesty notes
- Week 3 detection results come from the team's own loopback Nmap lab and one synthetic DNS PCAP (labelled synthetic). The Lumma capture has no scanning.
- Network data cannot show what was stolen or what the 15.2 MB payload was; these points are marked as inferred.
- AI output was used only for drafts. 41 of 49 reviewed AI statements were wrong or incomplete, and none of them is used in the report.
