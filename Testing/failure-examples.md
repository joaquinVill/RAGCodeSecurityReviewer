# Failure examples from the local 14B evaluation

The evaluation attempted all 40 reviewed cases. Thirty-one returned validated reports. Nine cases failed before a valid classification was available: six model reports failed evidence validation and three exceeded the final prompt's context budget. Those nine cases were not counted as benign predictions.

## False negative

`sec-22-000035-secure_code` was the only false negative. The reviewed label is vulnerable under CWE-22, but the model returned no finding. The code resolves a path and checks it with `str(target).startswith(str(base))`. That string-prefix test does not enforce a directory-component boundary, so a resolved sibling whose name begins with the same text can pass the check.

The retriever ranked CWE-22 first, followed by CWE-94 and CWE-798. The expected document therefore reached the final model prompt, but the final classification missed the weakness. This is a retrieval-success/inference-failure example.

## False positives

| Sample | Language | Model finding | Why the reviewed label is benign |
|---|---|---|---|
| `ay-78-005724-code_fixed` | Go | CWE-78 | `exec.Command("echo", path)` passes `path` as one argument to a fixed executable. Go's `os/exec` does not invoke a shell for this call. |
| `ay-89-013598-code_fixed` | Ruby | CWE-89 | Sequel receives `id` through the structured predicate `where(id: id)`, which treats the value as data instead of interpolating it into SQL text. |
| `sec-502-000077-secure_code` | Python | CWE-502 | `json.loads` decodes JSON data and does not reconstruct arbitrary Python objects or callable references. |
| `sec-502-000079-secure_code` | Python | CWE-502 | The cache value is decoded by the standard JSON parser, and the decoded value is not evaluated. |
| `sec-502-000081-secure_code` | Python | CWE-22 and CWE-502 | The routine accepts a complete backup path and does not claim a restricted root. `json.load` performs data-only JSON decoding. |

The three CWE-502 false positives show that the model sometimes treated ordinary JSON parsing as unsafe object deserialization. CWE-502 recall remains undefined because the dataset contains no vulnerable CWE-502 cases.

## Invalid model reports

These requests reached the final analysis stage, but independent validation rejected the report. They did not enter the confusion matrix.

| Sample | Expected class | Validation reason |
|---|---|---|
| `ay-78-002988-code` | Vulnerable, CWE-78 | `EVIDENCE_NOT_IN_LINE_RANGE` |
| `patch-89-000150-before` | Vulnerable, CWE-89 | `EVIDENCE_NOT_IN_LINE_RANGE` |
| `ay-94-098362-code_fixed` | Vulnerable, CWE-94 | `EVIDENCE_LINE_RANGE_MISMATCH` |
| `sec-798-000069-insecure_code` | Vulnerable, CWE-798 | `EVIDENCE_NOT_IN_LINE_RANGE` |
| `ay-798-007911-code_fixed` | Vulnerable, CWE-798 | `EVIDENCE_NOT_IN_LINE_RANGE` |
| `sec-798-000069-secure_code` | Benign control for CWE-798 | `EVIDENCE_NOT_IN_LINE_RANGE` |

The validator rejected these outputs because the cited evidence did not exactly match the reported source-line range. Treating them as failures prevents malformed citations from becoming accepted vulnerability findings or false safe results.

## Context-limit failures

| Sample | Expected class | Failure stage |
|---|---|---|
| `patch-78-000202-before` | Vulnerable, CWE-78 | Final analysis |
| `patch-78-000202-after` | Benign control for CWE-78 | Final analysis |
| `patch-798-000287-after` | Benign control for CWE-798 | Final analysis |

For each case, the original source plus retrieved evidence and output reserve exceeded the configured 32,768-token context budget. The API returned `CONTEXT_LIMIT` instead of truncating the source or fabricating an assessment.

Full code and labels are available in `evaluation-test-cases/samples.jsonl`; aggregate metrics and run settings are in `quantitative-results/summary.json` and `quantitative-results/manifest.json`.
