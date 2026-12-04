<!-- model: llama3.2:3b | prompt: P3 | evidence_sha256: ddd207e77883bd1f | generated: 2026-11-28T15:11:02.538015+00:00 | seconds: 94 | STATUS: UNVERIFIED AI DRAFT -->

**IOC Table**

| Type | Value | Role | Confidence | Evidence Field |
| --- | --- | --- | --- | --- |
| Domain | whitepepper.su | C2 Domain | High | OBSERVED |
| Domain | whooptm.cyou | C2 Domain | High | OBSERVED |
| Domain | media.megafilehub4.lat | C2 Domain | Medium | OBSERVED |
| Domain | communicationfirewall-security.cc | Suspicious Domain | Medium | OBSERVED |
| Domain | holiday-forever.cc | Suspicious Domain | Low | OBSERVED |
| IP | 153.92.1.49 | C2 IP | High | OBSERVED |
| IP | 104.21.48.156 | C2 IP | Medium | OBSERVED |
| IP | 192.178.220.102 | C2 IP | Medium | OBSERVED |
| IP | 142.251.116.95 | C2 IP | Medium | OBSERVED |
| IP | 150.171.28.11 | C2 IP | Low | OBSERVED |
| Method | GET | HTTP Method | High | OBSERVED |
| Method | POST | HTTP Method | High | OBSERVED |
| Status | 200 | HTTP Status | High | OBSERVED |
| Status | 404 | HTTP Status | High | OBSERVED |
| URI | /api/set_agent | HTTP URI | High | OBSERVED |
| SID | 2066542 | Suricata Signature | High | OBSERVED |
| SID | 2066541 | Suricata Signature | High | OBSERVED |
| SID | 2014169 | Suricata Signature | Medium | OBSERVED |
| SID | 2014170 | Suricata Signature | Medium | OBSERVED |
| SID | 2027758 | Suricata Signature | Low | OBSERVED |
| SID | 2210054 | Suricata Signature | Low | OBSERVED |
| SID | 2066850 | Suricata Signature | Low | OBSERVED |
| SID | 2066851 | Suricata Signature | Low | OBSERVED |
| SID | 2066606 | Suricata Signature | Low | OBSERVED |
| SID | 2225003 | Suricata Signature | Low | OBSERVED |
| SID | 2225018 | Suricata Signature | Low | OBSERVED |

**Benign Indicators**

* Edge Microsoft (dst_ip: 150.171.28.11)
* Cloudflare (dst_ip: 104.17.25.14)
*cdnjs.cloudflare.com (dst_ip: 104.17.25.14)
* Bing (dst_ip: 23.222.241.148)
* Google Drive (dst_ip: 192.178.220.102)
* Google Play (dst_ip: 192.178.220.102)
* Microsoft Connection Test (sid: 2031071)
* ET INFO HTTP Request to .su TLD (Soviet Union) Often Malware Related (sid: 2014170)
* ET DNS Query for .cc TLD (sid: 2027758)
