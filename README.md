# Security Reviewer

Security Reviewer is a COSC 661 project that reviews source code for potential security weaknesses. The React editor sends the selected language and source text to an Express API. A local Qwen coder model describes possible issues, then Qwen3 Embedding turns those descriptions into a search vector. The API retrieves the three closest MITRE CWE documents by cosine similarity and gives them to the coder model for a second pass. The API validates the report, including its citations and line references, before returning it to the editor. Ollama runs both models locally, and the app treats submitted code as text.

The index covers CWE-22, CWE-78, CWE-89, CWE-94, CWE-502, and CWE-798. Findings and suggested fixes require developer review.

## Run locally

1. Install [Node.js 26 or newer](https://nodejs.org/en/download) and [Ollama](https://ollama.com/download). Clone the repository and open a terminal in its root.
2. Start Ollama. If the desktop app is already running, use its server. Otherwise, run `ollama serve` in a separate terminal and leave it open.
3. Download the models. Together they use about 10 GB of disk space.

   ```sh
   ollama pull qwen3-embedding:0.6b
   ollama pull qwen2.5-coder:14b
   ```

4. Install dependencies, build the frontend, and start Express.

   ```sh
   npm ci
   npm run build:frontend
   npm start
   ```

5. Open [http://127.0.0.1:3000](http://127.0.0.1:3000). When the page shows **Local service ready**, select a language, paste or upload a source file, and click **Analyze code**. If the service shows as unavailable, open [the health endpoint](http://127.0.0.1:3000/api/health) to check model availability and the embedding digest.

On a machine with less memory, pull `qwen2.5-coder:7b`, copy `.env.example` to `.env`, and set `ANALYSIS_MODEL=qwen2.5-coder:7b` before starting Express. Keep the embedding model compatible with the bundled index.

## Rebuild the CWE embeddings

The prepared documents and vectors are included. To recreate them, use Python 3.10 or newer and the local Ollama server from the setup above. The original corpus came from the [MITRE CWE 5.0 XML archive](https://cwe.mitre.org/data/archive.html). The first script extracts the six entries, the second produces one document per CWE, and the third calls Ollama to build the index. The index records the input hash, model digest, vector dimensions, and embedding settings.

From the repository root, download the versioned ZIP and save it as `cwec_latest.xml.zip` to preserve the source filename recorded in the original documents:

```sh
curl -fL https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip -o cwec_latest.xml.zip
python3 cwe-extraction/build_mitre_cwe_json.py cwec_latest.xml.zip mitre_cwe_rag.json
python3 cwe-extraction/prepare_cwe_documents.py mitre_cwe_rag.json cwe-extraction/cwe_documents.json
python3 create-embeddings/embed_cwe_documents.py
```

Restart Express after rebuilding so it loads the new index. The MITRE copyright and terms are included in [CWE-LICENSE.txt](cwe-extraction/CWE-LICENSE.txt).
