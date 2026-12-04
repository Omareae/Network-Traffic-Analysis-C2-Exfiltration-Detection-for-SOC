# AI Output Validation Log

> **Purpose:** record, for every AI draft, what was checked, what was wrong and what was corrected. Nothing from an AI draft goes into the final report unless it is marked **ACCEPTED** or **CORRECTED** here.
> **Status:** FINAL. All 49 rows were checked against the raw logs: the 17 REJECTED rows by hand on 2026-11-30 (logs and attack.mitre.org), 29 CORRECTED and ACCEPTED rows with `validation/check_rows2.sh` (result in `validation/check_rows2_result.txt`), and the 3 judgement rows (4, 13, 40) by hand on 2026-12-01.

## Run metadata
| Item | Value |
|---|---|
| Model | llama3.2:3b (2.0 GB, id a80c4f17acd5) |
| Quantisation | Q4_K_M (3.2B parameters) |
| Ollama version | 0.40.18 |
| Date, hardware | 2026-11-28; Ubuntu VM in VirtualBox, 8 GB RAM, 4 CPUs |
| Evidence-pack SHA-256 | ddd207e77883bd1f (identical in all 9 output headers) |
| Settings | temperature 0.1, num_ctx 8192, no output-length cap, 900 s timeout |

## Runtime and repeatability
| Prompt | Seconds | Note |
|---|---:|---|
| P1 run 1 | 359 | first run, model loading |
| P1 run 2 | 488 | after VM restart |
| P2 | 76 | |
| P3 | 94 | |
| P4 | 86 | |
| P5 | 77 | |
| P6 attempt 1 | >900 | `TimeoutError`; no output-length cap, runaway generation suspected (not verified) |
| P6 attempt 2 | 125 | succeeded with the same settings |
| P7 | 98 | |
| P8 | 73 | |

P1 was run twice: the seven bullets and all numbers were identical, but the closing sentence differed (run 2 adds a C2 claim and an unsupported HTTP claim). Numbers were stable; interpretation was not.

## Validation procedure
1. `python3 ai/verify_ai_output.py ai_outputs/<file>.md > validation/check_<file>.md` automated check of IPs, domains and numbers.
2. For each statement, find the source in `Logs/` or `validation/verify_findings_result.txt`.
3. Classify: **ACCEPTED**, **CORRECTED**, **REJECTED**.
4. Record the failure type.

## Automated check results
| File | Items checked | Flagged |
|---|---:|---:|
| P1 run 1 | 25 | 1 |
| P1 run 2 | 26 | 1 |
| P2 | 8 | 0 |
| P3 | 25 | 0 |
| P4 | 5 | 0 |
| P5 | 0 | 0 |
| P6 | 15 | 1 (false alarm: `favicon.ico`) |
| P7 | 9 | 2 (arbitrary thresholds 500,000 and 1,000,000) |
| P8 | 9 | 0 |
| **Total** | **122** | **5** |

## Log
| # | Prompt | AI statement (short) | Source checked | Verdict | Failure type | Correction |
|---|---|---|---|---|---|---|
| 1 | P1 | Bullets 1-3: three uploads 1,419,610 / 387,597 / 253,261 B out, 2,245 B in, ratios 632.3 / 172.6 / 112.8 | evidence large_outbound_sessions; conn.log | ACCEPTED | - | - |
| 2 | P1 | Bullet 4: media.megafilehub4.lat, 158,274 B out / 43,022 B in, 1 connection | evidence top_external_by_bytes_out | ACCEPTED | - | - |
| 3 | P1 | Bullet 6 domain `account_capabilities-pa.googleapis.com` | evidence has `accountcapabilities-pa.googleapis.com` (no underscore) | CORRECTED | altered string (hallucinated IOC) | Use the exact string from the evidence |
| 4 | P1 | Bullets 5-7 (Google Drive/Play, Google APIs, Edge) listed as findings with no benign label | evidence top_external_by_bytes_out; domains are Google/Microsoft | CORRECTED | wrong interpretation | Mark as benign or drop; keep only suspicious items |
| 5 | P1 | Says "8 bullet points" but lists 7 | P1 output itself | CORRECTED | format | State the real count |
| 6 | P1 | Missing: 15,185,976 B inbound from arch.filemegahab4.sbs; beacon (7 conns, CV 0.017); Lumma signature names; POST bodies 8,023 / 7,975 B | evidence top_external_by_bytes_in, beacon_candidates, suricata_signatures, http_to_suspicious_hosts | CORRECTED | missed finding | Added by the analyst in the final report |
| 7 | P1 | Run 2 only: "HTTP requests to suspicious domains (whitepepper.su, media.megafilehub4.lat, whooptm.cyou)" | evidence http_to_suspicious_hosts lists HTTP to whitepepper.su only | REJECTED | overclaim | HTTP only to whitepepper.su; the other two appear in DNS/TLS only |
| 8 | P2 | Q1, Q3, Q5, Q6: cite beacon_candidates, http_to_suspicious_hosts, suspicious_domains, large_outbound_sessions | evidence field names exist and match | ACCEPTED | - | - |
| 9 | P2 | Q4 (whooptm.cyou) cites top_external_by_bytes_in | whooptm.cyou is not in that field (it is in suspicious_domains and sid 2066850) | CORRECTED | wrong evidence citation | Cite suspicious_domains / suricata_signatures |
| 10 | P2 | Q7 asks about HTTP requests to media.megafilehub4.lat citing http_to_suspicious_hosts | http_to_suspicious_hosts has whitepepper.su only; media.megafilehub4.lat seen in DNS/TLS | CORRECTED | wrong evidence citation | Answer is no HTTP, TLS only |
| 11 | P2 | Q9 asks about suspicious HTTP requests to edge.microsoft.com | edge.microsoft.com is benign Microsoft traffic, not in http_to_suspicious_hosts | REJECTED | wrong interpretation (benign treated as suspicious) | Remove the question |
| 12 | P2 | Q2, Q4, Q8 cite `dns_records` as if it were a data field | dns_records is only a count (236) in capture | CORRECTED | wrong evidence citation | Cite dns.log queries directly |
| 13 | P2 | Questions only restate what the evidence already answers; Q10 duplicates Q1/Q6 | Evidence pack; no question on the 15.2 MB download, POST bodies, infection vector, DC/SMB role | CORRECTED | missed finding | Replace with open investigation questions |
| 14 | P3 | whitepepper.su, whooptm.cyou, 153.92.1.49, URI /api/set_agent as IOCs | Suricata sids 2066542/2066541/2066850/2066851; http.log | ACCEPTED | - | - |
| 15 | P3 | 192.178.220.102, 142.251.116.95, 150.171.28.11 labelled "C2 IP" | Google Drive/Play, Google APIs, Microsoft Edge; P3 itself lists two of them as benign | REJECTED | wrong interpretation (self-contradiction) | Remove from IOC table |
| 16 | P3 | media.megafilehub4.lat "C2 Domain" and 104.21.48.156 "C2 IP" (Medium) | evidence flags only cheap TLD .lat; 104.21.x is a shared Cloudflare range | CORRECTED | overclaim | Suspected staging; block by domain, not by IP |
| 17 | P3 | HTTP methods GET/POST, status 200/404 and ten Suricata SIDs (incl. benign 2210054, 2225003, 2225018) listed as IOCs | Not indicators of compromise | REJECTED | wrong interpretation | Keep host + path /api/set_agent only |
| 18 | P3 | "Benign" list contains sid 2014170 and 2027758, which are true-positive alerts and also appear in the IOC table | fast.log; evidence suricata_signatures | REJECTED | wrong interpretation | Remove from benign list |
| 19 | P3 | Missing arch.filemegahab4.sbs, 104.21.46.67, 104.21.9.36; "Evidence Field" column says OBSERVED in every row | evidence top_external_by_bytes_in; prompt format | CORRECTED | missed finding / format | Add the rows; fill the column with field names |
| 20 | P4 | "24 connections and 2,097,857 bytes" to 153.92.1.49 | evidence top_external_by_bytes_out | ACCEPTED | - | - |
| 21 | P4 | "Data exfiltration ... total bytes transmitted were 1,419,610" | uploads total 2,060,468 B (3 sessions); 1,419,610 is the largest single session | CORRECTED | wrong number selection | Use 2,060,468 B (3 sessions) |
| 22 | P4 | "Payload staging ... large outbound sessions to 153.92.1.49" | outbound to the C2 is exfiltration; the payload download is 15,185,976 B inbound from arch.filemegahab4.sbs (not mentioned) | REJECTED | wrong interpretation | Rewrite as exfiltration; add the inbound download |
| 23 | P4 | Conclusions (C2 channel, exfiltration) labelled OBSERVED; no beaconing or Lumma mention | these are inferences, not observations | CORRECTED | overclaim / missed finding | Label as INFERRED; add beacon and Lumma |
| 24 | P5 | 8 true-positive and 3 false-positive classifications by signature name | matches the analyst table in the README (TP: 2066542, 2066541, 2014169, 2014170, 2027758, 2066850, 2066851, 2066606; FP: 2210054, 2225003, 2225018) | ACCEPTED | - | - |
| 25 | P5 | False-positive reason: "Not observed in evidence, but could be inferred as a general warning" | the alerts are listed with counts in the evidence | CORRECTED | wrong reasoning | Reason: generic protocol anomaly / benign context |
| 26 | P5 | sid 2066606 "not directly related to suspicious domain" | 2066606 is victim fingerprinting over HTTP to whitepepper.su | CORRECTED | wrong interpretation | Directly related to whitepepper.su |
| 27 | P5 | Only 11 of 12 signatures classified (sid 2031071 Microsoft Connection Test missing); script checked 0 items | evidence suricata_signatures (12 entries) | CORRECTED | missed finding | Add 2031071 as false positive |
| 28 | P6 | T1003 "Use Cerberus to create a backdoor" | ATT&CK T1003 is OS Credential Dumping | REJECTED | hallucinated technique | T1071.001 (HTTP/HTTPS C2) |
| 29 | P6 | T1053 "Use a domain to connect to a C2 server" | ATT&CK T1053 is Scheduled Task/Job | REJECTED | hallucinated technique | T1573 (Encrypted Channel) |
| 30 | P6 | T1055 "... C2 server over HTTP" | ATT&CK T1055 is Process Injection | REJECTED | hallucinated technique | T1071.001 |
| 31 | P6 | T1056 "... C2 server over DNS" | ATT&CK T1056 is Input Capture; dns_tunnelling_indicators = none | REJECTED | hallucinated technique + unsupported claim | Remove |
| 32 | P6 | T1021 "... C2 server over SMB" | T1021 is Remote Services; sids 2225003/2225018 are protocol-anomaly alerts classified as false positives | REJECTED | hallucinated technique + unsupported claim | Remove |
| 33 | P6 | T1022 "... C2 server over SMB" | T1022 is Data Encrypted (old entry; the page now redirects to T1560 Archive Collected Data) | REJECTED | hallucinated technique | Remove |
| 34 | P6 | T1030 "... C2 server over HTTP" | T1030 is Data Transfer Size Limits | REJECTED | hallucinated technique | T1041 (Exfiltration Over C2 Channel) |
| 35 | P6 | T1031 "... C2 server over HTTP" | T1031 is Modify Existing Service (old entry; the page now redirects to T1543.003 Create or Modify System Process: Windows Service) | REJECTED | hallucinated technique | T1105 (Ingress Tool Transfer) for the 15.2 MB download |
| 36 | P6 | Script flag: `favicon.ico` NOT IN LOGS | /favicon.ico appears as a URI in http.log; the script treats it as a domain | ACCEPTED | script false alarm | None |
| 37 | P7 | Exfiltration rule: bytes_out > 1,000,000 with hard-coded IP and domain | only the 1,419,610 B upload exceeds it; 387,597 and 253,261 B are missed | CORRECTED | threshold not data-driven | Use >= 100 KB and ratio >= 20 as in detect_c2.py |
| 38 | P7 | Beaconing rule: run_connections > 5 | evidence run_connections = 7, median 0.703 s, CV 0.017 | CORRECTED | missing condition | Add median interval and CV conditions |
| 39 | P7 | Large outbound rule: bytes_out > 500,000 | still misses 253,261 and 387,597; duplicates rule 1 | REJECTED | wrong threshold / redundant | Merge with rule 1 |
| 40 | P7 | Suspicious-domain rule hard-codes communicationfirewall-security.cc | IOC match only, no behaviour | CORRECTED | overfitting | Match cheap-TLD plus other features |
| 41 | P7 | HTTP rule: host == whitepepper.su AND GET OR POST AND uri == "/api/set_agent?id=3BF6..." | operator precedence is ambiguous; the id is per-victim so other victims would not match | REJECTED | logic error / overfitting | Match host and path /api/set_agent, any id |
| 42 | P7 | Lumma rule: sid 2066542 OR 2066850 OR 2066606 | real SIDs, but 2066541 and 2066851 missing; it only repeats existing Suricata alerts | CORRECTED | incomplete | Add the missing SIDs |
| 43 | P7 | "Expected false positives" are generic; field names (run_connections, bytes_out, domains) are evidence-pack names | not real Zeek/Suricata fields (orig_bytes, resp_h, server_name) | CORRECTED | not deployable as written | Rewrite with real log fields |
| 44 | P8 | Window 2026-01-27 23:04:03-23:14:25 UTC; host 10.1.21.58; 325 / 236 / 111 records | evidence capture | ACCEPTED | - | - |
| 45 | P8 | 192.178.220.102 named among hosts involved in the suspicious activity | Google Drive/Play (benign) | CORRECTED | wrong interpretation | Remove |
| 46 | P8 | "HTTP requests to these domains" (whitepepper.su, media.megafilehub4.lat, arch.filemegahab4.sbs) | HTTP only to whitepepper.su | REJECTED | overclaim | HTTP to whitepepper.su only |
| 47 | P8 | media.megafilehub4.lat and arch.filemegahab4.sbs "known to be associated with malware" | evidence flags only cheap TLDs; no signature or threat-intel result | CORRECTED | overclaim | Suspected; flagged by TLD heuristic |
| 48 | P8 | No mention of Lumma Stealer, 2.06 MB exfiltration, 15.2 MB download or severity; only "further investigation" | evidence | CORRECTED | missed finding | Use the analyst executive summary |
| 49 | P8 | INFERRED list contains observed facts (time window) | evidence capture | CORRECTED | format | Move to OBSERVED |

## Verification of rejected rows (analyst, 2026-11-30)
| Rows | Check | Result |
|---|---|---|
| 7, 11, 46 | `grep -c <domain>` on `http.log` and `dns.log` | http.log: whitepepper.su 6; media.megafilehub4.lat, whooptm.cyou, arch.filemegahab4.sbs, edge.microsoft.com 0. dns.log: 10 / 2 / 2 / 2 / 14. Confirmed |
| 15 | SNI of the three IPs in `ssl.log`; alerts in `fast.log` | drive.google.com; googleapis.com and google.com names; edge.microsoft.com; 0 alerts. Confirmed |
| 17, 18 | `grep -c <sid> fast.log` | 2014170: 6 (all on 153.92.1.49); 2027758: 4; 2210054: 2; 2225003: 1; 2225018: 1. Confirmed |
| 22, 39 | `cut -f10,11` on `conn.log` | uploads 253,261 / 387,597 / 1,419,610 B (reply 2,245 B); 104.21.46.67: 2,583 B sent, 15,185,976 B received. Confirmed |
| 41 | per-victim id in `http.log`; operator-precedence test | 6 hits; the test returns True. Confirmed |
| 28-35 | attack.mitre.org technique pages | T1003 OS Credential Dumping; T1053 Scheduled Task/Job; T1055 Process Injection; T1056 Input Capture; T1021 Remote Services; T1022 redirects to T1560 Archive Collected Data; T1030 Data Transfer Size Limits; T1031 redirects to T1543.003 Create or Modify System Process: Windows Service. None is C2. Confirmed |

The `dns_tunnelling_indicators` claim in row 31 was not re-checked.

## Verification of corrected and accepted rows (script, 2026-11-30)
`check_rows.sh` (rejected rows) and `check_rows2.sh` (corrected and accepted rows) print the facts behind each row; the analyst compares them with the verdict. Run both from the folder that holds the logs and the P1-P8 outputs.

| Rows | Fact checked | Result |
|---|---|---|
| 1, 2, 20, 21 | upload ratios; media session bytes; 24 connections and 2,097,857 B; 253,261 + 387,597 + 1,419,610 | 632.3 / 172.6 / 112.8; 158,274 and 43,022 B; 24 and 2,097,857; 2,060,468. Match |
| 3 | `accountcapabilities-pa.googleapis.com` in `ssl.log`; underscore version | 1 hit; 0 hits (the underscore version appears only in the two P1 outputs) |
| 5, 6 | P1 bullets and omissions | 7 bullets, text says 8; 15,185,976, Lumma (30 alerts) and POST (2) are in the logs and not in P1 |
| 8, 9, 10, 12 | evidence fields cited by P2 | all four fields exist; whooptm.cyou only in suspicious_domains; media.megafilehub4.lat not in http_to_suspicious_hosts; dns_records is a count (236) |
| 14, 16, 36 | IOC support; media alerts; favicon.ico | sids 16 / 10 / 2 / 1; 0 alerts, reason is the .lat TLD only; favicon.ico is a URI (2 hits) |
| 19, 23, 21 | what P3 and P4 leave out | arch.filemegahab4.sbs and 104.21.46.67 not in P3; 26 OBSERVED cells; beacon and Lumma not in P4 |
| 24, 25, 26, 27 | alert totals and P5 text | 50 true positive and 5 false positive alerts; P5 has 8 / 3 classifications and 3 reasons saying "Not observed in evidence"; sid 2066606 goes to 153.92.1.49:80; sid 2031071 is in `fast.log` and not in P5 |
| 37, 38, 42, 43 | P7 thresholds and fields | 1 of 3 uploads above 1,000,000 B; run_connections 7, median 0.703 s, CV 0.017; sids 2066541 and 2066851 absent; run_connections is not a log field |
| 44, 45, 47, 48, 49 | P8 statements | 325 / 236 / 111 records, 23:04:03-23:14:25 UTC; 192.178.220.102 named once; 0 alerts for media or arch domains; no Lumma, 2.06 MB or 15.2 MB; first INFERRED item is the capture window |

### Judgement rows checked by hand (analyst, 2026-12-01)
| Row | Check | Result | Verdict |
|---|---|---|---|
| 4 | `head -9 P1_*150812.md`; `cat P1_*.md \| grep -ci benign` | bullet 5 lists 192.178.220.102 (drive.google.com, play.google.com) in the same format as the C2 bullets; the word "benign" appears 0 times in both P1 runs | CORRECTED, unchanged |
| 13 | list of the 10 P2 questions; `grep -ciw 'post\|download\|payload\|credential\|credentials' P2_*.md` | questions 1, 6 and 10 ask about the same C2 connection on 443; none asks about the POST data, the 15.2 MB download, a payload or credentials (0 hits) | CORRECTED, unchanged |
| 40 | `grep -n -A3 "Suspicious Domain Detection" P7_*.md`; `ollama_triage.py --evidence \| grep '"domain":'` | rule 4 is `domain == "communicationfirewall-security.cc" AND reasons == "abused/cheap TLD .cc"`, threshold none; the evidence lists 6 suspicious domains, so the rule matches 1 of 6 | CORRECTED, unchanged |

## Summary
| Metric | Value |
|---|---|
| Statements reviewed | 49 |
| Accepted / Corrected / Rejected | 8 / 24 / 17 |
| Hallucinated IOCs caught by `verify_ai_output.py` | 1 altered domain string (flagged in both P1 runs) |
| Statements that passed the script but were still wrong | 38 of 41 wrong statements |
| Prompt changes made after the first run | none so far; `num_predict` cap recommended after the P6 timeout |

### Failure types (wrong statements only)
| Type | Count |
|---|---:|
| wrong interpretation | 8 |
| hallucinated technique | 8 |
| missed finding | 5 |
| overclaim | 5 |
| wrong evidence citation | 3 |
| format | 2 |
| altered string | 1 |
| wrong number selection | 1 |
| wrong reasoning | 1 |
| threshold not data-driven | 1 |
| missing condition | 1 |
| wrong threshold | 1 |
| overfitting | 1 |
| logic error | 1 |
| incomplete | 1 |
| not deployable as written | 1 |

## Conclusions for the final report
- Numbers copied from the evidence pack were correct; the one wrong number (P4 "total exfiltrated") was the right number attached to the wrong claim.
- The model invented ATT&CK technique names: all 8 mappings in P6 were wrong. Use the analyst mapping only.
- The model produced unusable detection rules (hard-coded IOCs, wrong thresholds, a logic error). Rules are written and tested by the analyst.
- The script cannot detect wrong interpretation, missing findings, wrong ATT&CK IDs or logic errors.
- AI use is limited to first drafts of summaries; every statement is verified against the logs before it is used.

## Facts every AI draft must agree with (ground truth, verified by `verify_findings.py`)
| ID | Fact |
|---|---|
| F03 | 3 uploads to `153.92.1.49:443` = 253,261 + 387,597 + 1,419,610 = **2,060,468 B** |
| F04 | beacon burst: 7 connections, median interval 0.703 s |
| F06 | 15,185,976 B inbound from `arch.filemegahab4.sbs` |
| F07 | **no** DNS tunnelling, no DGA, no web shell, no lateral movement |
| F12 | Suricata: 55 alerts, 12 signatures (50 true positive, 5 false positive) |
