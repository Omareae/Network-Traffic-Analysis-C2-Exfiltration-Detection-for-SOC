# Change log (package review, 2026-12-04)

Each week was audited against the booklet deliverables for Project 1. No captures, tool output or findings were invented. Items that need real evidence are marked NEEDS OMAR.

## Week 1
- **Fixed a factual error:** the reverse lookup of `2.20.114.163` was described as having no PTR record. The team's own screenshot shows it resolves to `a2-20-114-163.deploy.static.akamaitechnologies.com` (Akamai). Corrected in the annotated PCAP analysis and the baseline summary.
- **Fixed an outdated limitation:** the analysis said no successful file transfer (200 OK) was captured. `uu.pcapng` (in the repo, not referenced) contains it. Added section 6 to the annotated PCAP analysis with a packet table parsed from the file (26 packets).
- Rebuilt all four PDFs (the originals had overlapping captions, a stray bracket and blank pages). Screenshots are now placed with captions, in `03_Annotated_PCAP/screenshots/`. Markdown sources added. Removed the `_1` suffixes from file names; fixed the reference to `packet_analysis.docx`.
- Protocol map: SMB, Kerberos and LDAP were marked "theory only" but are observed in the Week 2 capture; updated. Added a column note for IPv6 loopback and the Week 2 addresses.
- Cheat sheet: added a section of hunting filters for Weeks 2 and 3. Filters we did not run are labelled "Reference".
- Added `README.md` (deliverable map) and a placeholder for `baseline_traffic.pcapng`.
- NEEDS OMAR: top-5 conversations table (`[fill in]` cells remain as NEEDS OMAR, with the command to get them); baseline PCAP; screenshot of `uu.pcapng`.

## Week 2
- Added the missing title, a deliverables-to-booklet table and a capture provenance note. The report cites 51,181 packets (full exercise capture) but the repo PCAP has 23,448 packets (checked in Week 3).
- Ports table: it said no unusual ports and omitted `49668` (dynamic RPC to the domain controller) and local discovery ports that are in `conn.log`. Corrected.
- Beaconing row: clarified that 16 is the number of TLS sessions to the C2 and the 0.70 s beacon is a 7-connection burst (re-checked in `conn.log`).
- Added the 15.2 MB inbound transfer and the ECH detail (SNI `cloudflare-ech.com`), SMB totals across all sessions, NXDOMAIN explanation, and the note that `fast.log` times are UTC-5.
- `hiyter.com` was in `iocs.csv` and Week 3 but not in the report; added it as "suspicious, unconfirmed" (low confidence) with its IPs.
- `iocs.csv`: added Confidence and Source columns.
- Verified from the logs: 55 alerts and 12 signatures, per-signature counts, 3 uploads totalling 2,060,468 B, SMB only to `10.1.21.2`.
- Added `Evidence/README.md` and a placeholder for `suspicious_traffic.pcap`. NEEDS OMAR: the PCAP, its SHA-256, VirusTotal check date.

## Week 3
- MITRE: T1082 (host-level discovery) replaced by T1592.002 for remote OS fingerprinting; "T1008/T1071 (beaconing)" corrected (beaconing is a behaviour, mapped to T1071.001; T1008 Fallback Channels added for the secondary domains, marked Inferred). Updated the Markdown, the CSV and the Week 4 report. Recorded tool output was left unchanged and the note says so.
- Nmap output file heading said "Top-1000" for `-F` (top 100); corrected. The scan report now shows the `--max-retries 0` option that was actually used.
- README rewritten with a booklet deliverables table, the files to add back, and run instructions. `suspicious_traffic.pcap` is referenced as not included.
- Re-ran `detect_c2.py` on the logs (numbers reproduce) and `tests_detectors.py` (8/8 pass). `detect_scan.py` needs `scapy`, which was not available here, so it was not re-run.
- NEEDS OMAR: optional screenshots of the Nmap lab and detector output.

## Week 4
- Used the newest Week 4 version (the copy inside the Week 3 ZIP was older, with the F5/F6 wording before the ECH correction).
- Regenerated the final report PDF from the Markdown with a larger font; MITRE rows and the team line updated for consistency with Week 3 and the top-level README.
- README: added a booklet check table and notes. Re-ran `verify_findings.py`: 13/13 pass.
- Not re-run: the Ollama outputs and the review dates in the validation log are the team's own records.

## Whole project
- Wrote the top-level `README.md` (overview, structure, deliverable map, reproduction, team and roles placeholders, open items).
- Team names were inconsistent between READMEs (6 names vs 3 names, "Omar Khalid" vs "Omar Eid Abdelrhman Abdelhafez"). Not resolved: placeholders added.
- Each ZIP stays under 15 MB.
