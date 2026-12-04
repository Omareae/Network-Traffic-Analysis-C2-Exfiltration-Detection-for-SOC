# Week 4: AI-Assisted Network Triage & Final Reporting

Project 1: Network Traffic Analysis & C2/Exfiltration Detection for SOC (Digital Egypt Pioneers, cybersecurity track).

| Deliverable | File |
|---|---|
| **Final Network Threat Detection Report** (with executive summary and recommendations) | [`Final_Network_Threat_Detection_Report.pdf`](Final_Network_Threat_Detection_Report.pdf) · [`.md`](Final_Network_Threat_Detection_Report.md) |
| **AI prompt library** | [`ai/prompt_library.md`](ai/prompt_library.md) |
| **Human-validated findings** | [`validation/verify_findings.py`](validation/verify_findings.py) → [`validation/verify_findings_result.txt`](validation/verify_findings_result.txt) (13/13 pass), [`validation/AI_Validation_Log.md`](validation/AI_Validation_Log.md) |
| Executive summary, remediation/detection recommendations | Sections 1 and 8 of the final report |

## Booklet check
| Booklet deliverable | Status |
|---|---|
| Final Network Threat Detection Report | Done (PDF regenerated 2026-12-04 with a larger font; MITRE and team lines updated) |
| AI prompt library | Done (`ai/prompt_library.md`, prompts P1 to P8) |
| Human-validated findings | Done (49 AI statements reviewed; 13/13 checks pass) |
| Executive summary | Done (Section 1) |
| Remediation / detection recommendations | Done (Section 8) |

## Tools
| File | Purpose |
|---|---|
| `ai/ollama_triage.py` | Builds an evidence pack from the logs and sends prompts P1–P8 to a local Ollama model |
| `ai/verify_ai_output.py` | Flags IPs, domains, numbers and false "absent" claims in an AI draft that are not supported by the logs |
| `validation/verify_findings.py` | Re-derives every headline finding from the raw logs |
| `validation/synthetic_test_sample.md` + `synthetic_test_result.md` | Test of the verifier on a hand-written sample with known errors (not model output) |

## Run it
```bash
ollama pull llama3.2:3b
python3 ai/ollama_triage.py --list
python3 ai/ollama_triage.py --prompt P1 --dry-run         # inspect the exact prompt
python3 ai/ollama_triage.py --all --model llama3.2:3b     # saves drafts in ai_outputs/
python3 ai/verify_ai_output.py ai_outputs/<file>.md       # first-pass fact check
python3 validation/verify_findings.py                     # ground truth
```
Then record the review of every AI statement in `validation/AI_Validation_Log.md`.

## Principle
AI drafts, humans decide. Facts in the final report come from the logs (checked by code), never from model output.

## Results of the 2026-11-28 run
Outputs of P1–P8 are in `ai_outputs/`, the automated checks in `validation/check_*.md` and the human review (49 statements) in `validation/AI_Validation_Log.md`.

## Notes
- `validation/verify_findings.py` reads the Week 2 logs through a relative path, so keep the project folder structure (`../../2-Protocol Analysis & Anomaly Identification/Logs`).
- The Ollama run (2026-11-28) and the review dates in `AI_Validation_Log.md` are the team's own records. They were not re-run or re-checked when this package was assembled, except that `verify_findings.py` was re-run and passes 13/13.
- **Needs team input:** names and roles of the students who worked on Week 4 (top-level `README.md`).
