# Automated fact-check: synthetic_test_sample.md

Checked 10 items - **5 need human review**

| Type | Item | Result |
|---|---|---|
| IP | `10.1.21.58` | OK |
| IP | `153.92.1.49` | OK |
| IP | `185.234.72.19` | NOT IN LOGS - possible hallucination |
| DOMAIN | `arch.filemegahab4.sbs` | OK |
| DOMAIN | `update-secure-cdn.net` | NOT IN LOGS - possible hallucination |
| DOMAIN | `whitepepper.su` | OK |
| NUMBER | `2,060,468` | OK |
| NUMBER | `9,999,999` | NOT FOUND as a field value / in evidence (check arithmetic or rounding) |
| CLAIM | `DNS tunnelling (not present)` | REVIEW: sentence asserts it -> "- The attacker used DNS tunneling to hide the traffic and moved laterally to the domain co" |
| CLAIM | `lateral movement (not present)` | REVIEW: sentence asserts it -> "- The attacker used DNS tunneling to hide the traffic and moved laterally to the domain co" |
