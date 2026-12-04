#!/bin/bash
# Verification of the REJECTED rows of AI_Validation_Log.md
# Run from the folder that contains conn.log, dns.log, ssl.log, http.log, fast.log
cd "$(dirname "$0")" || exit 1

echo "=== Rows 7, 11, 46: HTTP vs DNS hits per domain ==="
echo "(expected: http.log = 6 0 0 0 0 ; dns.log = 10 2 2 2 14, in the order listed)"
for d in whitepepper.su media.megafilehub4.lat whooptm.cyou arch.filemegahab4.sbs edge.microsoft.com; do
  echo "$d   http.log=$(grep -c $d http.log)   dns.log=$(grep -c $d dns.log)"
done

echo
echo "=== Row 15: names behind the three IPs (all Google / Microsoft) ==="
for ip in 192.178.220.102 142.251.116.95 150.171.28.11; do
  echo "--- $ip   (alerts in fast.log: $(grep -c $ip fast.log), expected 0)"
  grep $ip ssl.log | cut -f10 | sort | uniq -c
done

echo
echo "=== Rows 17, 18: Suricata alerts ==="
echo "2014170 total (expected 6): $(grep -c 2014170 fast.log)"
echo "2014170 on the C2 153.92.1.49 (expected 6): $(grep 2014170 fast.log | grep -c 153.92.1.49)"
echo "2027758 (expected 4): $(grep -c 2027758 fast.log)"
echo "2210054 (expected 2): $(grep -c 2210054 fast.log)"
echo "2225003 (expected 1): $(grep -c 2225003 fast.log)"
echo "2225018 (expected 1): $(grep -c 2225018 fast.log)"

echo
echo "=== Rows 22, 39: bytes sent / received (orig_bytes, resp_bytes) ==="
echo "Last 3 sessions to the C2 153.92.1.49 (expected 253261, 387597, 1419610 sent; 2245 received):"
grep 153.92.1.49 conn.log | cut -f10,11 | sort -n | tail -3
echo "Sessions to 104.21.46.67 (expected 2583 sent, 15185976 received):"
grep 104.21.46.67 conn.log | cut -f10,11

echo
echo "=== Row 41: HTTP rule ==="
echo "Hits of the per-victim id in http.log (expected 6): $(grep -c 3BF67EC05320C5729578BE4C0ADF174C http.log)"
echo "Precedence test, host=False GET=False POST=True uri=True (expected True):"
python3 -c "print(False and False or True and True)"

echo
echo "=== Rows 28-35: open these pages in Firefox and read the technique name ==="
for t in T1003 T1053 T1055 T1056 T1021 T1022 T1030 T1031; do echo "https://attack.mitre.org/techniques/$t/"; done
