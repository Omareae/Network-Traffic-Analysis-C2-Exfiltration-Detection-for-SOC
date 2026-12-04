# Week 3 – Deliverable 1: Scan Detection Report (Recon / Discovery)

## 1. Objective
Detect Nmap-based reconnaissance: port scanning, OS fingerprinting and service enumeration, from packet captures.

## 2. Data sources and an important scope note
| Source | Contains scanning? | Used for |
|---|---|---|
| `2-Protocol Analysis & Anomaly Identification/Evidence/suspicious_traffic.pcap` (Lumma Stealer case; **not in the transfer ZIP, Omar adds it back**) | **No** (checked: `conn.log` shows only ports 53, 80, 88, 135, 389, 443, 445, 5228, 49668) | False-positive check |
| `1-Network-Fundamentals/03_Annotated_PCAP/*.pcapng` | No | False-positive check |
| `lab/nmap_scan_lab.pcap` (**generated in a controlled loopback lab**) | **Yes** | Detection development and validation |

The malicious PCAP in this project is an infostealer case with no scanning, so a dedicated lab was built. Nmap was run **only against `127.0.0.1`** (own machine) with three local services (`lab/lab_services.py`: HTTP 8080, fake FTP 2121, fake SSH 2222). Full commands and Nmap output: `lab/nmap_commands_and_output.txt`.

> The lab can be reproduced in minutes (see §6). Re-running it on your own VM and replacing the PCAP is recommended so the evidence is yours.

## 3. What the scans looked like on the wire
| Phase | Command | Network behaviour (from `nmap_scan_lab.pcap`) |
|---|---|---|
| Port scan | `nmap -sS -p 1-1024 --max-retries 0` | 1,030 SYN packets, **all with TCP window = 1024**, one per destination port in <1 second; each closed port answered with RST/ACK |
| Service enumeration | `nmap -sV -p 2121,2222,8080` | Full connections to open ports; banners grabbed (FTP/SSH); HTTP probes `GET /HNAP1`, `POST /sdk`, `GET /evox/about`; Nmap identified ProFTPD 1.3.5, OpenSSH 8.9p1, Python http.server |
| OS fingerprinting | `nmap -O --osscan-guess` | Malformed probes: **8 NULL-flag packets**, **8 SYN+FIN+PSH+URG**, **2 ECN-SYN**, **2 FIN+PSH+URG (Xmas)**; unusual window sizes (e.g. 4, 256) |
| NSE / default scripts | included in `-sV` | `GET /nmaplowercheck<random>` and user-agent `Nmap Scripting Engine` |
| Connect scan | `nmap -sT -F` | `connect()` to the 100 most common ports; full handshake (then immediate close) only on open ports, RST on closed ones |

Nmap result for OS detection: "Linux 2.6.32 (97%)…" – the guess was inaccurate because loopback gives poor conditions. Nmap itself warned about this, which is a useful reminder that fingerprint output is a hint, not proof.

## 4. Detection indicators (what an analyst should look for)
1. **Fan-out:** one source touching many distinct destination ports (or hosts) in a short window. Lab: 1,082 distinct ports in 10 s.
2. **Half-open pattern:** many SYN → RST/ACK pairs, almost no completed handshakes.
3. **Tool fingerprint:** SYN with window 1024 (Nmap default for `-sS`).
4. **Illegal flag combinations:** NULL (`0x00`), FIN+PSH+URG (`0x29`), SYN+FIN+PSH+URG (`0x2b`), ECN SYN – these almost never occur in normal traffic.
5. **Application-layer probes:** `/nmaplowercheck`, `/HNAP1`, `/evox/about`, `/sdk`, user-agent `Nmap Scripting Engine`.

## 5. Results
**`detection/detect_scan.py`** on the lab PCAP (`results/scan_detection_lab.txt`):
- Severity **HIGH**, source 127.0.0.1, 1,082 distinct ports / 10 s, 1,030 SYN with window 1024.
- Open ports discovered by the scanner: **2121, 2222, 8080** (matches Nmap output exactly).
- OS-fingerprint probes: NULL ×8, SYN|FIN|PSH|URG ×8, ECN ×2, Xmas ×2.
- Nmap HTTP signatures: `/HNAP1`, `/evox/about`, `/nmaplowercheck`, `/sdk`, `Nmap Scripting Engine`.

**Suricata** (`detection/custom.rules`, SIDs 9000001-9000007) fired: SYN scan, NULL, Xmas, SYN+FIN+PSH+URG, NSE `/nmaplowercheck`, NSE user-agent, `/HNAP1`+`/evox/about` (`results/suricata_validation.txt`).

**False-positive check:** `detect_scan.py` on `suspicious_traffic.pcap` and `file_transfer_http.pcapng` → *no scanning detected*. Suricata recon rules produced no alerts on the benign baseline.

## 6. Reproduce
```bash
# terminal 1: services       terminal 2: capture             terminal 3: scan
python3 lab/lab_services.py   sudo tcpdump -i lo -w lab/nmap_scan_lab.pcap 'tcp and host 127.0.0.1'
nmap -sS -p 1-1024 --max-retries 0 127.0.0.1 ; nmap -sV -p 2121,2222,8080 127.0.0.1 ; nmap -O --osscan-guess -p 2121,2222,8080 127.0.0.1 ; nmap -sT -F 127.0.0.1
python3 detection/detect_scan.py lab/nmap_scan_lab.pcap
suricata -r lab/nmap_scan_lab.pcap -S detection/custom.rules -c /etc/suricata/suricata.yaml -l out/ -k none \
  --set vars.address-groups.HOME_NET=any --set vars.address-groups.EXTERNAL_NET=any
```

## 7. Evidence still needed from the team
- Optional: Wireshark screenshots of the Nmap lab capture (SYN scan with window 1024, NULL/Xmas probes, NSE requests) and a terminal screenshot of `detect_scan.py` output, so the report has visual evidence like Week 2.

## 8. Limitations
- Loopback traffic has no latency/NAT and Nmap's OS guess is unreliable there.
- Slow scans (e.g. `-T1`, one port per minute) evade the 10-second window; use longer windows or per-host daily distinct-port counters in a SIEM.
- Scans from many sources (distributed) need aggregation by target rather than by source.
