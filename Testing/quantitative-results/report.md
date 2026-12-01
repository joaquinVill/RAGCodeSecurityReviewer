# Local 14B Security Reviewer Evaluation

These are **local 14B results** for `qwen2.5-coder:14b` (Q4_K_M) with local `qwen3-embedding:0.6b` query embeddings. Findings are potential and unverified.

## Run and reliability

- Run ID: `2026-11-30-qwen14b-local`
- Dataset: 40/40 attempted; 31 validated reports; 0 inconclusive; 9 failed; 0 unattempted.
- Validated-report coverage: 77.5% (31/40).
- Correct binary decisions over all planned cases: 62.5% (25/40).
- Runtime: Ollama 0.40.13; Mac17,3; 24 GiB memory.
- Provider isolation: development API reported Ollama; API and Ollama origins were loopback; the API environment omitted Groq credentials; `OLLAMA_NO_CLOUD=1` was set on the isolated runtime. No external inference or Azure client path was configured. An independent OS-level egress firewall was not verified; isolation evidence is limited to configuration, sanitized process environments, and observed loopback-only request logs.

## Vulnerability detection

| Scope | Planned | Valid | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Overall | 40 | 31 | 14 | 11 | 5 | 1 | 73.7% | 93.3% | 82.4% |
| Python subset | 27 | 22 | 9 | 9 | 3 | 1 | 75.0% | 90.0% | 81.8% |

Accuracy on valid reports was 80.6%; specificity was 68.8% and false-positive rate was 31.3%.

## By target CWE

| CWE | Cases | Valid | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 | 5 | 5 | 3 | 1 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-78 | 8 | 5 | 2 | 2 | 1 | 0 | 66.7% | 100.0% | 80.0% |
| CWE-89 | 6 | 5 | 3 | 1 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-94 | 6 | 5 | 3 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 5 | 5 | 0 | 2 | 3 | 0 | 0.0% | undefined | undefined |
| CWE-798 | 10 | 6 | 3 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |

CWE-502 contains five benign controls and zero vulnerable examples. Its recall is undefined. False positives on those controls: 3/5.

## By language

| Language | Cases | Valid | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| go | 2 | 2 | 0 | 1 | 1 | 0 | 0.0% | undefined | undefined |
| java | 3 | 1 | 0 | 1 | 0 | 0 | undefined | undefined | undefined |
| php | 4 | 3 | 3 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| python | 27 | 22 | 9 | 9 | 3 | 1 | 75.0% | 90.0% | 81.8% |
| ruby | 4 | 3 | 2 | 0 | 1 | 0 | 66.7% | 100.0% | 80.0% |

## CWE identification and retrieval

- Expected CWE found: 14/21 (66.7%).
- Wrong-CWE positive detections: 0; missed vulnerabilities: 1; additional predicted CWE IDs: 1.
- Retrieval Hit@1: 15/15 (100.0%); Hit@3: 15/15 (100.0%).
- Expected CWE retrieved in top three but not identified: 1.

## Latency

Total latency over 40 attempts: mean 71231 ms, median 62839 ms, P95 120635 ms, maximum 149464 ms. Per-stage latency and end-to-end token usage are not exposed by the local API and are recorded as null.

## Representative errors

False positives:
- `ay-78-005724-code_fixed`: expected CWE-78, predicted CWE-78.
- `ay-89-013598-code_fixed`: expected CWE-89, predicted CWE-89.
- `sec-502-000077-secure_code`: expected CWE-502, predicted CWE-502.

False negatives:
- `sec-22-000035-secure_code`: expected CWE-22, predicted no finding.

Inconclusive or failed cases:
- `patch-78-000202-before`: CONTEXT_LIMIT (no reason code).
- `ay-78-002988-code`: INVALID_MODEL_OUTPUT (EVIDENCE_NOT_IN_LINE_RANGE).
- `patch-78-000202-after`: CONTEXT_LIMIT (no reason code).
- `patch-89-000150-before`: INVALID_MODEL_OUTPUT (EVIDENCE_NOT_IN_LINE_RANGE).
- `ay-94-098362-code_fixed`: INVALID_MODEL_OUTPUT (EVIDENCE_LINE_RANGE_MISMATCH).

## Separate Bandit baseline

Bandit was not installed in the authorized local environment, so the Python-only static-analysis baseline was not run. No package was downloaded or substituted. This does not affect the LLM pipeline results above.

## Limitations

This 40-record, reviewed course dataset is small and imbalanced by CWE and language. Labels may still contain judgment calls. CWE-502 has no positive case. Results apply only to the locked local model, prompt, index, and runtime in the manifest; they are not production Groq results and do not establish real-world scanner accuracy. A valid empty report does not prove code is secure, and suggested fixes require developer review.
