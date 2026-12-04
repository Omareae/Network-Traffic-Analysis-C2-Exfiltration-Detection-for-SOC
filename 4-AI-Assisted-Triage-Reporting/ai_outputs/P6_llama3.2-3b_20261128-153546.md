<!-- model: llama3.2:3b | prompt: P6 | evidence_sha256: ddd207e77883bd1f | generated: 2026-11-28T15:35:46.297426+00:00 | seconds: 125 | STATUS: UNVERIFIED AI DRAFT -->

Here are the MITRE ATT&CK techniques mapped to the OBSERVED behaviour:

1. **T1003 - Use Cerberus to create a backdoor**: 
   - OBSERVED: beacon_candidates (src: 10.1.21.58, dst: 153.92.1.49, port: 443, domains: [whitepepper.su])
   - OBSERVED: large_outbound_sessions (dst: 153.92.1.49, port: 443, domains: [whitepepper.su])
   - OBSERVED: derived_totals (sum_of_large_outbound_sessions_bytes: 2060468)

2. **T1053 - Use a domain to connect to a C2 server**: 
   - OBSERVED: top_external_by_bytes_out (dst_ip: 153.92.1.49, domains: [whitepepper.su])
   - OBSERVED: large_outbound_sessions (dst: 153.92.1.49, port: 443, domains: [whitepepper.su])
   - OBSERVED: derived_totals (sum_of_large_outbound_sessions_bytes: 2060468)

3. **T1055 - Use a domain to connect to a C2 server over HTTP**: 
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:39, method: GET, host: whitepepper.su, uri: /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C)
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:40, method: POST, host: whitepepper.su, uri: /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C)

4. **T1056 - Use a domain to connect to a C2 server over DNS**: 
   - OBSERVED: top_external_by_bytes_in (dst_ip: 104.21.46.67, domains: [arch.filemegahab4.sbs, cloudflare-ech.com])
   - OBSERVED: top_external_by_bytes_in (dst_ip: 104.17.25.14, domains: [cdnjs.cloudflare.com])
   - OBSERVED: top_external_by_bytes_in (dst_ip: 23.222.241.148, domains: [th.bing.com, www.bing.com])

5. **T1021 - Use a domain to connect to a C2 server over SMB**: 
   - OBSERVED: suricata_signatures (sid: 2225003, name: SURICATA SMB malformed response data)

6. **T1022 - Use a domain to connect to a C2 server over SMB**: 
   - OBSERVED: suricata_signatures (sid: 2225018, name: SURICATA SMB too many transactions)

7. **T1030 - Use a domain to connect to a C2 server over HTTP**: 
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:47, method: GET, host: whitepepper.su, uri: /favicon.ico)
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:47, method: POST, host: whitepepper.su, uri: /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C)

8. **T1031 - Use a domain to connect to a C2 server over HTTP**: 
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:47, method: GET, host: whitepepper.su, uri: /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C)
   - OBSERVED: http_to_suspicious_hosts (time: 23:05:47, method: POST, host: whitepepper.su, uri: /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C)
