#!/bin/bash
# Fact checks for the CORRECTED and ACCEPTED rows of AI_Validation_Log.md
# Run from the folder that has the logs (conn, dns, ssl, http, fast) and the P1..P8 output files.
# The script prints facts. YOU decide whether the verdict in the log is right.
cd "$(dirname "$0")" || exit 1
EVPY="${EVPY:-$HOME/project1/4-AI-Assisted-Triage-Reporting/ai/ollama_triage.py}"
EV=/tmp/ev_rows.json
if [ -f "$EVPY" ]; then python3 "$EVPY" --evidence > $EV 2>/dev/null; else echo "(evidence script not found: rows that need it will be skipped)"; fi
row() { echo; echo "--- Row $1: $2"; }
where() { [ -s $EV ] && python3 -c "
import json,sys
e=json.load(open('$EV'))
print('   fields that contain \"$1\":', [k for k,v in e.items() if '$1' in json.dumps(v)])"; }

row 1 "three uploads and ratios (expected ratios 632.3 172.6 112.8)"
for x in 1419610 387597 253261; do awk -v x=$x 'BEGIN{printf "   %d / 2245 = %.1f\n", x, x/2245}'; done
row 2 "media.megafilehub4.lat session (expected: 158274 43022, 1 connection)"
grep 104.21.48.156 conn.log | cut -f10,11; echo "   connections: $(grep -c 104.21.48.156 conn.log)"
row 3 "altered domain (expected: real name 1 hit, underscore version 0 hits in the logs)"
echo "   accountcapabilities-pa.googleapis.com in ssl.log: $(grep -c accountcapabilities-pa.googleapis.com ssl.log)"
echo "   account_capabilities in ssl.log: $(grep -c account_capabilities ssl.log)  in P1 outputs: $(cat P1_*.md | grep -c account_capabilities) (1 per run = 2)"
row 4 "benign bullets: see Row 15 results of check_rows.sh (Google / Microsoft names). Judgement."
row 5 "P1 bullets (expected: 7 bullets in each run, and the text says 8)"
for f in P1_*.md; do echo "   $f: bullets=$(grep -c '^•' $f)  says-8=$(grep -c '8 bullet' $f)"; done
row 6 "items the logs have but P1 never mentions (expected: in logs 1 / in P1 0)"
echo "   15185976 in conn.log: $(grep -c 15185976 conn.log)   in P1 outputs: $(cat P1_*.md | grep -c 15185976)"
echo "   Lumma in fast.log: $(grep -c Lumma fast.log)   in P1 outputs: $(cat P1_*.md | grep -ci lumma)"
echo "   POST requests in http.log: $(grep -c -P '\tPOST\t' http.log)   in P1 outputs: $(cat P1_*.md | grep -c POST)"
row 8 "evidence fields cited by Q1, Q3, Q5, Q6 exist (expected: all True)"
[ -s $EV ] && python3 -c "
import json; e=json.load(open('$EV'))
print('  ', {k:(k in e) for k in ['beacon_candidates','http_to_suspicious_hosts','suspicious_domains','large_outbound_sessions']})"
row 9 "Q4 whooptm.cyou: where is it in the evidence? (expected: NOT top_external_by_bytes_in)"; where whooptm.cyou
row 10 "Q7 media.megafilehub4.lat: expected NOT http_to_suspicious_hosts"; where media.megafilehub4.lat
row 12 "dns_records is only a count (expected: 236)"
[ -s $EV ] && python3 -c "
import json; e=json.load(open('$EV')); print('   dns_records =', e['capture']['dns_records'])"
row 13 "Judgement: read P2 and compare the questions with the evidence."
row 14 "IOC support (expected sids 16 10 2 1, set_agent 6)"
for s in 2066542 2066541 2066850 2066851; do echo "   sid $s: $(grep -c $s fast.log)"; done
echo "   /api/set_agent in http.log: $(grep -c /api/set_agent http.log)"
row 16 "media.megafilehub4.lat has no Suricata alert (expected 0); evidence reasons:"
echo "   alerts: $(grep -c megafilehub4 fast.log)"
[ -s $EV ] && python3 -c "
import json; e=json.load(open('$EV'))
print('  ', [d for d in e['suspicious_domains'] if 'media' in d['domain']])"
row 19 "domains missing from the P3 IOC table (expected: in logs yes / in P3 0)"
echo "   arch.filemegahab4.sbs in dns.log: $(grep -c arch.filemegahab4.sbs dns.log)   in P3: $(grep -c arch.filemegahab4 P3_*.md)"
echo "   104.21.46.67 in conn.log: $(grep -c 104.21.46.67 conn.log)   in P3: $(grep -c 104.21.46.67 P3_*.md)"
echo "   table rows with OBSERVED in the Evidence Field column: $(grep -c '| OBSERVED |' P3_*.md)"
row 20 "connections and bytes to 153.92.1.49 (expected: 24 2097857)"
awk -F'\t' '$5=="153.92.1.49"{n++; s+=$10} END{print "   " n, s}' conn.log
row 21 "the three uploads add up to (expected 2060468); P4 says 1419610"
echo "   sum = $((253261+387597+1419610))   '1419610' in P4: $(grep -c 1419610 P4_*.md)"
row 23 "P4 labels and missing topics (expected: OBSERVED many, beacon/Lumma 0)"
echo "   OBSERVED: $(grep -c OBSERVED P4_*.md)   beacon or Lumma: $(grep -ci 'beacon\|lumma' P4_*.md)"
row 24 "alert totals (expected: true positive 50, false positive 5)"
tp=0; for s in 2066542 2066541 2014169 2014170 2027758 2066850 2066851 2066606; do tp=$((tp+$(grep -c $s fast.log))); done
fp=0; for s in 2210054 2225003 2225018 2031071; do fp=$((fp+$(grep -c $s fast.log))); done
echo "   TP=$tp FP=$fp"
echo "   P5 classifications (expected 8 true / 3 false): true=$(grep -c '^[0-9]*\. .* - TRUE_POSITIVE' P5_*.md) false=$(grep -c '^[0-9]*\. .* - FALSE_POSITIVE' P5_*.md)"
row 25 "P5 reason text 'Not observed in evidence' (the alerts are in fast.log: 2210054, 2225003, 2225018)"
echo "   lines with that phrase in P5: $(grep -c 'Not observed in evidence' P5_*.md)"
row 26 "sid 2066606 destination (expected: 153.92.1.49:80)"
grep 2066606 fast.log | grep -o '{TCP}.*'
row 27 "Microsoft Connection Test (expected: fast.log 1, P5 0)"
echo "   fast.log: $(grep -c 2031071 fast.log)   P5: $(grep -c 'Microsoft Connection Test' P5_*.md)"
row 36 "favicon.ico is a URI, not a domain (expected 2 hits)"
echo "   http.log: $(grep -c favicon.ico http.log)"
row 37 "uploads above 1,000,000 bytes (expected 1 of 3)"
echo "   $(grep 153.92.1.49 conn.log | cut -f10 | awk '$1>1000000' | wc -l) of 3 (uploads 253261 387597 1419610)"
row 38 "beacon numbers in the evidence (expected run_connections 7, median 0.703, cv 0.017)"
[ -s $EV ] && python3 -c "
import json; e=json.load(open('$EV')); b=e['beacon_candidates'][0]
print('   ', b['run_connections'], b['interval_median_s'], b['interval_cv'])"
row 40 "Judgement: P7 rule 4 names one domain only: $(grep -c communicationfirewall P7_*.md) mention(s) in P7"
row 42 "P7 Lumma rule leaves out sids (expected 0 and 0 in P7)"
echo "   2066541 in P7: $(grep -c 2066541 P7_*.md)   2066851 in P7: $(grep -c 2066851 P7_*.md)"
row 43 "P7 field names are not real log fields (expected: conn.log 0, P7 more than 0)"
echo "   run_connections in conn.log: $(grep -c run_connections conn.log)   in P7: $(grep -c run_connections P7_*.md)"
echo "   real conn.log fields: $(grep -m1 '#fields' conn.log | cut -f9-12 | tr '\t' ' ')"
row 44 "capture window and record counts (expected 325 / 236 / 111, 23:04:03 to 23:14:25 UTC)"
for f in conn dns ssl; do echo "   $f.log records: $(grep -vc '^#' $f.log)"; done
a=$(grep -v '^#' conn.log | cut -f1 | sort -n | head -1 | cut -d. -f1); b=$(grep -v '^#' conn.log | cut -f1 | sort -n | tail -1 | cut -d. -f1)
echo "   first: $(date -u -d @$a '+%F %T')   last: $(date -u -d @$b '+%F %T')"
row 45 "P8 names 192.178.220.102 (expected: 1 or more); it is drive.google.com in ssl.log"
echo "   mentions in P8: $(grep -c 192.178.220.102 P8_*.md)"
row 47 "no Suricata alert for media or arch domains (expected 0 0)"
echo "   megafilehub4: $(grep -c megafilehub4 fast.log)   filemegahab4: $(grep -c filemegahab4 fast.log)"
row 48 "P8 leaves out (expected 0 0 0)"
echo "   Lumma: $(grep -ci lumma P8_*.md)   2.06 MB: $(grep -c '2,06\|2060468\|2\.06' P8_*.md)   15.2 MB: $(grep -c '15185976\|15\.2' P8_*.md)"
row 49 "P8 INFERRED list (the first item is the capture window, an observed fact)"
sed -n '/INFERRED/,$p' P8_*.md | head -4
echo
echo "Done. Compare each result with the verdict in AI_Validation_Log.md."
