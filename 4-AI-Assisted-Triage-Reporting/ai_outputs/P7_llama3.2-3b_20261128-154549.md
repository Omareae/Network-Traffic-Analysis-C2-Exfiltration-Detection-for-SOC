<!-- model: llama3.2:3b | prompt: P7 | evidence_sha256: ddd207e77883bd1f | generated: 2026-11-28T15:45:49.622154+00:00 | seconds: 98 | STATUS: UNVERIFIED AI DRAFT -->

Here are the proposed 6 detections with the exact fields and thresholds based on the beaconing and exfiltration numbers in the evidence:

1. **Exfiltration Detection**
   - **Suricata/Zeek/SIEM Logic:** `dst_ip == 153.92.1.49 AND domains == "whitepepper.su" AND bytes_out > 1000000`
   - **Threshold:** 1000000 bytes out
   - **Expected False Positive:** Legitimate DNS queries for whitepepper.su

2. **Beaconing Detection**
   - **Suricata/Zeek/SIEM Logic:** `src == 10.1.21.58 AND dst == 153.92.1.49 AND port == 443 AND domains == "whitepepper.su" AND run_connections > 5`
   - **Threshold:** 5 run connections
   - **Expected False Positive:** Legitimate HTTPS connections

3. **Large Outbound Session Detection**
   - **Suricata/Zeek/SIEM Logic:** `dst_ip == 153.92.1.49 AND port == 443 AND domains == "whitepepper.su" AND bytes_out > 500000`
   - **Threshold:** 500000 bytes out
   - **Expected False Positive:** Legitimate HTTPS connections

4. **Suspicious Domain Detection**
   - **Suricata/Zeek/SIEM Logic:** `domain == "communicationfirewall-security.cc" AND reasons == "abused/cheap TLD .cc"`
   - **Threshold:** None
   - **Expected False Positive:** Legitimate domain names

5. **HTTP Request to Suspicious Host Detection**
   - **Suricata/Zeek/SIEM Logic:** `host == "whitepepper.su" AND method == "GET" OR method == "POST" AND uri == "/api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C"`
   - **Threshold:** None
   - **Expected False Positive:** Legitimate HTTP requests

6. **Malware Stealer Detection**
   - **Suricata/Zeek/SIEM Logic:** `sid == 2066542 OR sid == 2066850 OR sid == 2066606`
   - **Threshold:** None
   - **Expected False Positive:** Legitimate malware detection alerts
