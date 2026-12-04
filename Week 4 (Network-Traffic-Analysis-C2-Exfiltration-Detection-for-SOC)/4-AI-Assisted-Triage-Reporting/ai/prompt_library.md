# AI Prompt Library (Week 4)

All prompts are executed by `ai/ollama_triage.py` against a **local** model (Ollama), so no log data leaves the machine.
Every prompt = **system guardrails** + **task** + **evidence pack** (JSON computed by code from the Zeek/Suricata logs).
Dry-run any prompt without a model: `python3 ai/ollama_triage.py --prompt P1 --dry-run`

## Shared system guardrails (prepended to every prompt)
> You are a SOC Tier-2 network analyst assistant. Use ONLY the EVIDENCE block. Never invent IPs, domains, byte counts, times or CVEs. If something is not in the evidence write 'NOT IN EVIDENCE'. Quote values exactly as given. Mark every statement as OBSERVED (directly in evidence) or INFERRED (your reasoning). Be concise.

**Why:** small local models hallucinate indicators and round numbers. The guardrails (1) limit the source of truth, (2) force exact quoting, (3) separate fact from inference so the analyst knows what to challenge.

## The prompts
| ID | Use case | Task given to the model | Expected output | Main risk to check |
|---|---|---|---|---|
| P1 | PCAP findings summary | ≤ 8 bullets: host, destination (IP + domain), numbers; one-line severity | Bullet list | Wrong numbers; calling benign Google/Microsoft traffic malicious |
| P2 | Investigation prompts | 10 follow-up questions (endpoint, proxy, EDR, TI, email), each tied to evidence | Question list | Generic questions not tied to evidence |
| P3 | IOC summary | IOC table (type, value, role, confidence, evidence field) + probably-benign list | Table | **Invented IOCs**; blocking CDN IPs shared with legit sites (Cloudflare 104.21.x / 172.67.x) |
| P4 | Report writing | "Technical Findings" section: C2, exfiltration, staging, plus "Confidence and gaps" | 3–4 paragraphs | Overclaiming (e.g. stating *what* was stolen) |
| P5 | Alert triage | TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW per Suricata signature with reason | Table | Calling retransmission/SMB alerts malicious |
| P6 | MITRE mapping | Techniques for OBSERVED behaviour only, with OBSERVED/INFERRED | Table | Mapping techniques with no evidence (T1071.004, T1505.003) |
| P7 | Detection ideas | 6 detections with fields, thresholds and one false positive each | List | Thresholds not based on the evidence numbers |
| P8 | Executive summary | ≤ 150 words, non-technical | Paragraph | Jargon; invented impact |

## Run procedure
```bash
ollama pull llama3.2:3b                         # or qwen2.5:7b, mistral, etc.
python3 ai/ollama_triage.py --all --model llama3.2:3b      # outputs -> ai_outputs/
for f in ai_outputs/*.md; do python3 ai/verify_ai_output.py "$f" --md "validation/check_$(basename $f)"; done
```
Then validate manually and fill `validation/AI_Validation_Log.md`.

## Prompting tips that matter on small models
1. Keep the evidence pack small (≈2k tokens). The pack here is ~6.5 KB of JSON.
2. Temperature 0.1 for factual tasks.
3. One task per prompt; do not ask for summary + MITRE + recommendations together.
4. Give exact field names (the pack uses the same names as Zeek: `bytes_out`, `interval_median_s`, …).
5. Re-run the same prompt twice: unstable numbers between runs reveal guessing.
