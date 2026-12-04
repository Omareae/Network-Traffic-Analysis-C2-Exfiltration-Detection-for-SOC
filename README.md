# Week 3: Recon, C2 & Exfiltration Detection

Project 1: Network Traffic Analysis & C2/Exfiltration Detection for SOC (Digital Egypt Pioneers, cybersecurity track).

## Booklet deliverables

| Booklet deliverable | File |
|---|---|
| Scan detection report | [`01_Scan_Detection_Report.md`](01_Scan_Detection_Report.md) |
| C2 / exfiltration analysis | [`02_C2_Exfiltration_Analysis.md`](02_C2_Exfiltration_Analysis.md) |
| MITRE ATT&CK mapping (Reconnaissance, Discovery, Command and Control, Exfiltration) | [`03_MITRE_ATTACK_Mapping.md`](03_MITRE_ATTACK_Mapping.md), [`mitre_attack_mapping.csv`](mitre_attack_mapping.csv) |
| Detection logic for beaconing / exfiltration | [`04_Detection_Logic.md`](04_Detection_Logic.md), code in `detection/` |

## Folder layout
```
detection/   detect_scan.py, detect_c2.py, custom.rules (Suricata)
lab/         lab_services.py, nmap_commands_and_output.txt, nmap_scan_lab.pcap, synthetic_dns_test.pcap
results/     tool output (scan, C2, Suricata validation, self-test)
tests_detectors.py   unit tests on synthetic data
```
`lab/nmap_scan_lab.pcap` was captured by the team on loopback. `lab/synthetic_dns_test.pcap` is **synthetic** test data (it is not a real capture) and is labelled as such in the reports.

## Key findings
- **Recon:** Nmap scan lab detected (1,082 ports in 10 s, SYN window 1024, OS-fingerprint probes, NSE URIs). No scanning exists in the Lumma capture.
- **C2:** `whitepepper.su` (`153.92.1.49`): beacon burst of 7 connections at 0.703 s (CV 0.017), score 88/100.
- **Exfiltration:** 3 uploads = **2,060,468 B** over the C2 TLS channel.
- **Staging:** about 15.2 MB inbound from `arch.filemegahab4.sbs` (inferred, volume and direction only).
- **Not present:** DGA, DNS tunnelling, web shell.

## Files you must add back (removed from the transfer ZIP for size)
| File | Put it here | Used by |
|---|---|---|
| `suspicious_traffic.pcap` (about 20 MB) | `../2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap` | `results/scan_detection_false_positive_check.txt`, Suricata validation on the Lumma PCAP |
| `baseline_traffic.pcapng` (about 31 MB) | `../1-Network-Fundamentals/03_Annotated_PCAP/baseline_traffic.pcapng` | false-positive check in `04_Detection_Logic.md` section 8 |

`detect_c2.py` and the unit tests only need the Zeek logs in `../2-Protocol Analysis & Anomaly Identification/Logs/` and the Python standard library.

## Quick start (run from this folder, keep the project folder structure)
```bash
python3 detection/detect_c2.py "../2-Protocol Analysis & Anomaly Identification/Logs"
python3 tests_detectors.py
pip install scapy                       # only for the scan detector
python3 detection/detect_scan.py lab/nmap_scan_lab.pcap
```
Checked on 2026-12-04: `detect_c2.py` reproduces the numbers above and `tests_detectors.py` passes 8/8.

## Needs team input
- Optional screenshots of the Nmap lab in Wireshark and of the detector output (Week 3 has none yet).
- Names and roles of the students who worked on Week 3 (see the top-level `README.md`).
