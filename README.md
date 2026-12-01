# Security Reviewer

[Live deployment](https://security-reviewer.belgiumcentral.cloudapp.azure.com/)

Security Reviewer is a COSC 661 project that flags potential weaknesses in source code. A local Qwen2.5-Coder model drafts findings. The app embeds those findings, retrieves the three closest MITRE CWE documents by cosine similarity, and gives the model that evidence for a second pass. The Express API validates the model's citations and line references before showing the report in the React editor. Submitted code stays local and is treated as text. Findings and suggested fixes require review.

The index covers CWE-22, CWE-78, CWE-89, CWE-94, CWE-502, and CWE-798. The prepared documents and embeddings are included.

## Testing

The [Testing package](Testing/README.md) contains all 40 reviewed test cases and their source and license notices. `quantitative-results/manifest.json` records the local 14B run configuration, `summary.json` contains the calculated metrics, and `report.md` presents those results for readers. `failure-examples.md` explains the observed false positives, false negative, invalid reports, and context-limit failures.

Install [Node.js 26+](https://nodejs.org/en/download) and [Ollama](https://ollama.com/download). Start the Ollama app or run `ollama serve` in a separate terminal. From the repository root, run:

```sh
ollama pull qwen3-embedding:0.6b
ollama pull qwen2.5-coder:14b
npm ci
npm run build:frontend
npm start
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). When the editor shows **Local service ready**, select a language, paste or upload code, and click **Analyze code**. If readiness fails, check [/api/health](http://127.0.0.1:3000/api/health) for model availability and index compatibility. To use the smaller `qwen2.5-coder:7b` model, pull it and set `ANALYSIS_MODEL` in a local `.env` using [`.env.example`](.env.example).

If Ollama reports a different embedding model digest, run `python3 create-embeddings/embed_cwe_documents.py` with Ollama running, then restart Express. To regenerate the prepared documents themselves, use Python 3.10+ and the [MITRE CWE 5.0 archive](https://cwe.mitre.org/data/archive.html):

```sh
curl -fL https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip -o cwec_latest.xml.zip
python3 cwe-extraction/build_mitre_cwe_json.py cwec_latest.xml.zip mitre_cwe_rag.json
python3 cwe-extraction/prepare_cwe_documents.py mitre_cwe_rag.json cwe-extraction/cwe_documents.json
python3 create-embeddings/embed_cwe_documents.py
```

The [MITRE CWE license](cwe-extraction/CWE-LICENSE.txt) accompanies the bundled data.
