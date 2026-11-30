#!/usr/bin/env python3
"""Embed prepared CWE documents using an already-running local Ollama server.

From the repository root:
  python3 create-embeddings/embed_cwe_documents.py

Defaults: cwe-extraction/cwe_documents.json -> create-embeddings/cwe_embeddings.json
Override with --input, --output, --model, --endpoint, --context-length, --timeout.
Only document text is sent to Ollama; metadata and bibliography stay in the
index. Each document remains intact: truncate=false makes oversized input fail.
Output is written atomically after all documents succeed. No models are pulled,
no source code is executed, and only loopback HTTP endpoints are supported.
The index uses L2-normalized vectors; use the same model/dimensions for queries.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = 'qwen3-embedding:0.6b'


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OllamaClient:
    def __init__(self, endpoint, timeout):
        url = urlsplit(endpoint)
        if (url.scheme != 'http' or url.hostname not in ('localhost', '127.0.0.1', '::1')
                or url.username or url.password or url.path not in ('', '/')
                or url.query or url.fragment):
            raise ValueError('Endpoint must be a local HTTP origin, e.g. http://localhost:11434')
        self.endpoint = endpoint.rstrip('/')
        self.timeout = timeout
        # Avoid environment proxies or redirects forwarding document text elsewhere.
        self.opener = build_opener(ProxyHandler({}), NoRedirects())

    def request(self, path, payload=None):
        body = json.dumps(payload, allow_nan=False).encode('utf-8') if payload is not None else None
        req = Request(self.endpoint + path, data=body, headers={'Content-Type': 'application/json'})
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                result = json.load(response)
        except HTTPError as error:
            detail = error.read(4096).decode('utf-8', errors='replace')
            raise ValueError(f'Ollama {path}: HTTP {error.code}: {detail}') from error
        except (URLError, OSError) as error:
            raise ValueError(f'Cannot reach local Ollama at {self.endpoint}: {error}') from error
        if not isinstance(result, dict) or result.get('error'):
            raise ValueError(f'Invalid Ollama response for {path}')
        return result


def validate_documents(documents):
    if not isinstance(documents, list) or not documents:
        raise ValueError('Input must be a nonempty array of prepared CWE documents')
    seen = set()
    for document in documents:
        if not isinstance(document, dict):
            raise ValueError('Each document must be an object')
        doc_id = document.get('document_id')
        if not isinstance(doc_id, str) or not re.fullmatch(r'CWE-[1-9]\d*', doc_id) or doc_id in seen:
            raise ValueError('Invalid or duplicate document_id')
        seen.add(doc_id)
        text, metadata = document.get('text'), document.get('metadata')
        if not isinstance(text, str) or not text.strip() or not isinstance(metadata, dict):
            raise ValueError(f'{doc_id}: missing text or metadata')
        if metadata.get('cwe_id') != doc_id or metadata.get('chunking_strategy') != 'one_document_per_cwe':
            raise ValueError(f'{doc_id}: inconsistent document metadata')
        if metadata.get('text_sha256') != hashlib.sha256(text.encode('utf-8')).hexdigest():
            raise ValueError(f'{doc_id}: text hash mismatch; regenerate prepared documents')


def find_model(request, model):
    models = request('/api/tags').get('models')
    if not isinstance(models, list):
        raise ValueError('Ollama did not return a model list')
    matches = [m for m in models if isinstance(m, dict) and m.get('name') == model]
    if len(matches) != 1 or not isinstance(matches[0].get('digest'), str) or not matches[0]['digest']:
        raise ValueError(f'Local model {model} not found with a digest; check ollama list')
    if matches[0].get('remote_host') or matches[0].get('remote_model') or model.endswith(':cloud'):
        raise ValueError('A downloaded local embedding model is required')
    return matches[0]


def normalize_vector(response, dimension=None):
    embeddings = response.get('embeddings')
    if not isinstance(embeddings, list) or len(embeddings) != 1:
        raise ValueError('Expected exactly one embedding per document')
    vector = embeddings[0]
    if not isinstance(vector, list) or not vector:
        raise ValueError('Embedding must be a nonempty numeric vector')
    if any(type(x) not in (int, float) or not math.isfinite(x) for x in vector):
        raise ValueError('Embedding contains nonfinite or nonnumeric values')
    if dimension is not None and len(vector) != dimension:
        raise ValueError('Embedding dimensions changed between documents')
    norm = math.hypot(*vector)
    if not math.isfinite(norm) or norm == 0:
        raise ValueError('Embedding has an invalid norm')
    return [x / norm for x in vector]


def build_index(documents, client, model, context_length):
    validate_documents(documents)
    # Always record an explicit tag to avoid ambiguity in model lookup.
    model = model if ':' in model else model + ':latest'
    installed = find_model(client.request, model)
    version = client.request('/api/version').get('version')
    if not isinstance(version, str) or not version:
        raise ValueError('Ollama version unavailable')
    indexed = []
    dimension = None
    for document in documents:
        doc_id = document['document_id']
        try:
            response = client.request('/api/embed', {
                'model': model, 'input': document['text'], 'truncate': False,
                'options': {'num_ctx': context_length},
            })
            if response.get('model') != model:
                raise ValueError('Response model does not match requested model')
            vector = normalize_vector(response, dimension)
        except ValueError as error:
            raise ValueError(f'{doc_id}: {error}') from error
        dimension = len(vector)
        indexed.append({
            **document, 'embedding': vector,
            'embedding_stats': {key: response[key] for key in
                                ('prompt_eval_count', 'total_duration', 'load_duration') if key in response},
        })
        print(f'Embedded {doc_id}: {dimension} dimensions', flush=True)
    if find_model(client.request, model)['digest'] != installed['digest']:
        raise ValueError('Model digest changed during embedding; rerun with a stable model')
    return {
        'schema_version': 1,
        'created_at': datetime.now(timezone.utc).isoformat(),
        'embedding_config': {
            'model': model, 'model_digest': installed['digest'],
            'model_details': installed.get('details', {}),
            'ollama_version': version, 'endpoint': client.endpoint,
            'context_length': context_length, 'truncate': False,
            'dimensions': dimension, 'normalization': 'l2',
            'document_input_format': 'prepared_text_without_prefix',
        },
        'documents': indexed,
    }


def save_index(output, index):
    """Keep an existing index intact if validation or serialization fails."""
    content = json.dumps(index, indent=2, ensure_ascii=False, allow_nan=False) + '\n'
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=output.parent,
                                         prefix='.cwe-embeddings-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=ROOT / 'cwe-extraction/cwe_documents.json')
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parent / 'cwe_embeddings.json')
    parser.add_argument('--model', default=DEFAULT_MODEL)
    parser.add_argument('--endpoint', default='http://localhost:11434')
    parser.add_argument('--context-length', type=int, default=8192)
    parser.add_argument('--timeout', type=float, default=120)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error('Input and output must be different files')
    if args.context_length <= 0 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('Context length and timeout must be positive')
    try:
        raw = args.input.read_bytes()
        documents = json.loads(raw)
        client = OllamaClient(args.endpoint, args.timeout)
        index = build_index(documents, client, args.model, args.context_length)
        index['input_sha256'] = hashlib.sha256(raw).hexdigest()
        save_index(args.output, index)
    except (ValueError, OSError) as error:
        parser.exit(1, f'Embedding failed; output was not replaced: {error}\n')
    print(f'Saved {len(documents)} embeddings to {args.output}')


if __name__ == '__main__':
    main()
