# Testing package

This folder collects the reviewed test cases and measured results used for the local Security Reviewer evaluation. It is intended to be committed with the repository so the reported numbers can be traced back to the evaluated dataset.

## Contents

### `evaluation-test-cases/`

`samples.jsonl` contains the 40 reviewed cases used in the scored run and has SHA-256 digest `4baa4beecdb7ae93dd53407b86471bff4ee8b30544f436426b91647dbe5aefb4`.

The cases include 21 vulnerable samples and 19 benign controls across Python, Go, PHP, Ruby, and Java. They cover CWE-22, CWE-78, CWE-89, CWE-94, CWE-502, and CWE-798. CWE-502 has five benign controls and no vulnerable example.

The samples were distributed through three Hugging Face datasets:

- `Mars203020/secmutbench`: 16 cases
- `rgaucher/security-vuln-patches`: 10 cases
- `ayshajavd/code-security-vulnerability-dataset`: 14 cases

Some `security-vuln-patches` records contain code from pinned GitHub repository revisions. Per-record source, revision, license, code hash, review rationale, and original-label metadata remain in the JSONL file. `attribution-and-licenses.md` contains the associated notices.

### `quantitative-results/`

These files record the completed `2026-11-30-qwen14b-local` run:

- `manifest.json`: dataset, model, index, prompt, runtime, and isolation metadata
- `summary.json`: machine-readable aggregate, per-CWE, per-language, Python-subset, retrieval, and latency metrics
- `report.md`: concise human-readable evaluation report

The run used local `qwen2.5-coder:14b` Q4_K_M generation and local `qwen3-embedding:0.6b` Q8_0 query embeddings. It produced 31 validated reports and 9 separately recorded failures. On the 31 validated reports, the confusion counts were TP 14, TN 11, FP 5, and FN 1. Precision was 73.7%, recall was 93.3%, F1 was 82.4%, and accuracy was 80.6%. Validated-report coverage over all 40 planned cases was 77.5%; correct binary decisions over that same denominator were 62.5%.

The valid-report metrics exclude failed analyses from the confusion matrix. The coverage and all-planned decision rate keep those failures visible. These are local 14B results for this fixed dataset and configuration, not production-model results or evidence of general scanner accuracy.

### `failure-examples.md`

This file lists all observed false positives, the false negative, invalid model reports, and context-limit failures. It separates classification mistakes from analyses that did not return a valid report.

