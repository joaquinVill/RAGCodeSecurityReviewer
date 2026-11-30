import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

export const ROOT = fileURLToPath(new URL('../', import.meta.url));
export const MODEL = 'qwen3-embedding:0.6b';
export const CWE_IDS = ['CWE-22', 'CWE-78', 'CWE-89', 'CWE-94', 'CWE-502', 'CWE-798'];
export const sha256 = (data: string | Uint8Array) => createHash('sha256').update(data).digest('hex');

export interface Settings {
  schema_version: number;
  index_path: string;
  source_documents_path: string;
  supported_cwe_ids: string[];
  model: string;
  endpoint: string;
  top_k: number;
  timeout_ms: number;
  max_query_characters: number;
  query_format_version: string;
  query_instruction: string;
}
export interface CweDocument {
  document_id: string;
  text: string;
  metadata: {
    cwe_id: string;
    name: string;
    source_url: string;
    text_sha256: string;
    chunking_strategy: string;
    text_format_version: string;
    provenance: Record<string, unknown>;
    references: unknown[];
    [key: string]: unknown;
  };
  embedding: number[];
}
export interface EmbeddingIndex {
  schema_version: number;
  input_sha256: string;
  embedding_config: {
    model: string;
    model_digest: string;
    dimensions: number;
    context_length: number;
    truncate: boolean;
    normalization: string;
    document_input_format: string;
    ollama_version: string;
    model_details: Record<string, unknown>;
    [key: string]: unknown;
  };
  documents: CweDocument[];
}
export interface SearchResult {
  document_id: string;
  cwe_id: string;
  score: number;
  text: string;
  source_url: string;
  metadata: CweDocument['metadata'];
}

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function positiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
function sameIds(ids: unknown[], expected: string[]) {
  return ids.length === expected.length && new Set(ids).size === ids.length &&
    expected.every(id => ids.includes(id));
}
export function localOrigin(endpoint: string): string {
  const url = new URL(endpoint);
  check(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) &&
    !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash,
  'Ollama endpoint must be a loopback HTTP origin such as http://localhost:11434');
  return url.origin;
}
export async function readJson(path: string): Promise<unknown> {
  try {
    return JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    throw new Error(`Cannot read JSON ${path}: ${(error as Error).message}`);
  }
}
export async function loadSettings(path = resolve(ROOT, 'config/retrieval.json')): Promise<Settings> {
  const value = await readJson(path);
  check(object(value), 'Invalid retrieval configuration');
  const settings = value as unknown as Settings;
  check(settings.schema_version === 1 && settings.model === MODEL &&
    Array.isArray(settings.supported_cwe_ids) && sameIds(settings.supported_cwe_ids, CWE_IDS),
  'Configuration must use the six supported CWE IDs and qwen3-embedding:0.6b');
  for (const key of ['top_k', 'timeout_ms', 'max_query_characters'] as const) {
    check(positiveInteger(settings[key]), `Invalid configuration ${key}`);
  }
  for (const key of ['index_path', 'source_documents_path', 'query_instruction'] as const) {
    check(typeof settings[key] === 'string' && settings[key].trim(), `Invalid configuration ${key}`);
  }
  check(settings.query_format_version === 'cwe-query-v1', 'Unsupported retrieval format version');
  localOrigin(settings.endpoint);
  return settings;
}

export function validateVector(value: unknown, dimensions?: number): number[] {
  check(Array.isArray(value) && value.length > 0 &&
    value.every(x => typeof x === 'number' && Number.isFinite(x)),
  'Embedding must be a populated array of finite numbers');
  check(dimensions === undefined || value.length === dimensions, 'Embedding dimension mismatch');
  const norm = Math.hypot(...value);
  check(Number.isFinite(norm) && norm > 0, 'Embedding must have a finite, nonzero norm');
  return value;
}

export function validateIndex(input: unknown): EmbeddingIndex {
  check(object(input) && object(input.embedding_config) && Array.isArray(input.documents), 'Invalid embedding index');
  const index = input as unknown as EmbeddingIndex;
  const config = index.embedding_config;
  check(index.schema_version === 1 && config.model === MODEL, 'Embedding model/schema mismatch');
  check(typeof config.model_digest === 'string' && /^[a-f0-9]{64}$/.test(config.model_digest), 'Invalid model digest');
  check(positiveInteger(config.dimensions) && config.dimensions <= 65536 && positiveInteger(config.context_length),
    'Invalid embedding dimensions/context length');
  check(config.truncate === false && config.normalization === 'l2' &&
    config.document_input_format === 'prepared_text_without_prefix', 'Unsupported embedding preparation settings');
  check(typeof config.ollama_version === 'string' && config.ollama_version && object(config.model_details),
    'Missing embedding model metadata');
  check(typeof index.input_sha256 === 'string' && /^[a-f0-9]{64}$/.test(index.input_sha256), 'Invalid input hash');
  check(index.documents.every(object) && sameIds(index.documents.map(d => d.document_id), CWE_IDS),
    'Index must contain exactly the six supported CWE IDs without duplicates');
  for (const document of index.documents) {
    check(typeof document.text === 'string' && document.text.trim() && object(document.metadata),
      `Missing text/metadata for ${document.document_id}`);
    const m = document.metadata;
    check(m.cwe_id === document.document_id && typeof m.name === 'string' && m.name.trim(), 'Inconsistent CWE metadata');
    check(m.source_url === `https://cwe.mitre.org/data/definitions/${m.cwe_id.slice(4)}.html`, 'Invalid MITRE source URL');
    check(m.text_sha256 === sha256(document.text), `Text hash mismatch for ${document.document_id}`);
    check(m.chunking_strategy === 'one_document_per_cwe' && m.text_format_version === 'cwe-document-v1',
      'Unsupported document preparation format');
    check(object(m.provenance) && typeof m.provenance.catalog_version === 'string' &&
      typeof m.provenance.catalog_date === 'string' &&
      typeof m.provenance.source_sha256 === 'string' && /^[a-f0-9]{64}$/.test(m.provenance.source_sha256) &&
      Array.isArray(m.references), 'Missing MITRE provenance or bibliography');
    const vector = validateVector(document.embedding, config.dimensions);
    check(Math.abs(Math.hypot(...vector) - 1) < 1e-6, 'Index vector does not match recorded L2 normalization');
  }
  return index;
}

export async function loadIndex(indexPath: string, sourcePath: string): Promise<EmbeddingIndex> {
  const index = validateIndex(await readJson(indexPath));
  let sourceBytes: Buffer;
  try { sourceBytes = await readFile(sourcePath); }
  catch (error) { throw new Error(`Cannot read source documents ${sourcePath}: ${(error as Error).message}`); }
  check(index.input_sha256 === sha256(sourceBytes), 'Prepared source file hash mismatch; regenerate the index');
  const sources = JSON.parse(sourceBytes.toString('utf8'));
  check(Array.isArray(sources) && sources.every(object) &&
    sameIds(sources.map(d => d.document_id), CWE_IDS), 'Invalid prepared source documents');
  for (const doc of index.documents) {
    const source = sources.find(d => d.document_id === doc.document_id);
    check(isDeepStrictEqual(source, { document_id: doc.document_id, text: doc.text, metadata: doc.metadata }),
      `MITRE documentation/metadata differs from source for ${doc.document_id}`);
  }
  return index;
}

export function cosineSimilarity(left: number[], right: number[]): number {
  validateVector(left);
  validateVector(right, left.length);
  const a = Math.hypot(...left), b = Math.hypot(...right);
  const score = left.reduce((sum, x, i) => sum + (x / a) * (right[i] / b), 0);
  return Math.max(-1, Math.min(1, score));
}
function result(document: CweDocument, score: number): SearchResult {
  return { document_id: document.document_id, cwe_id: document.metadata.cwe_id,
    score, text: document.text, source_url: document.metadata.source_url, metadata: document.metadata };
}
function topResults(results: SearchResult[], topK: number): SearchResult[] {
  check(positiveInteger(topK), 'topK must be a positive integer');
  return results.sort((a, b) => b.score - a.score || a.cwe_id.localeCompare(b.cwe_id, 'en')).slice(0, topK);
}
export function rankDocuments(index: EmbeddingIndex, queryVector: number[], topK = 3): SearchResult[] {
  validateVector(queryVector, index.embedding_config.dimensions);
  return topResults(index.documents.map(doc => result(doc, cosineSimilarity(queryVector, doc.embedding))), topK);
}

export class OllamaEmbedder {
  readonly endpoint: string;
  readonly settings: Settings;
  readonly index: EmbeddingIndex;
  readonly fetcher: typeof fetch;
  ollamaVersion?: string;

  constructor(index: EmbeddingIndex, settings: Settings, fetcher: typeof fetch = fetch) {
    this.index = validateIndex(index);
    check(settings.model === index.embedding_config.model, 'Configured and indexed models differ');
    this.endpoint = localOrigin(settings.endpoint);
    this.settings = settings;
    this.fetcher = fetcher;
  }
  async request(path: string, payload?: unknown, signal?: AbortSignal): Promise<Record<string, unknown>> {
    try {
      const response = await this.fetcher(this.endpoint + path, {
        method: payload === undefined ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload === undefined ? undefined : JSON.stringify(payload),
        redirect: 'error', signal: AbortSignal.any([AbortSignal.timeout(this.settings.timeout_ms), ...(signal ? [signal] : [])]),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body: unknown = await response.json();
      check(object(body) && !body.error, 'Malformed Ollama JSON response');
      return body;
    } catch (error) {
      throw new Error(`Local Ollama ${path} at ${this.endpoint} failed: ${(error as Error).message}`);
    }
  }
  async verifyModel(signal?: AbortSignal): Promise<void> {
    const body = await this.request('/api/tags', undefined, signal);
    check(Array.isArray(body.models), 'Malformed Ollama model list');
    const matches = body.models.filter(m => object(m) && m.name === this.settings.model);
    check(matches.length === 1, `Local embedding model ${this.settings.model} is not installed`);
    const installed = matches[0];
    check(!installed.remote_host && !installed.remote_model, 'Cloud models are not supported');
    check(installed.digest === this.index.embedding_config.model_digest, 'Ollama model digest differs from index; regenerate embeddings');
  }
  async initialize(signal?: AbortSignal): Promise<void> {
    await this.verifyModel(signal);
    const body = await this.request('/api/version', undefined, signal);
    check(typeof body.version === 'string' && body.version, 'Missing Ollama version');
    this.ollamaVersion = body.version;
  }
  async embedQuery(query: string, signal?: AbortSignal): Promise<number[]> {
    check(typeof query === 'string' && query.trim(), 'Query must be nonempty text');
    check(query.length <= this.settings.max_query_characters, 'Query exceeds configured character limit');
    if (!this.ollamaVersion) await this.initialize(signal);
    else await this.verifyModel(signal);
    const response = await this.request('/api/embed', {
      model: this.settings.model,
      input: `Instruct: ${this.settings.query_instruction}\nQuery: ${query}`,
      truncate: false, options: { num_ctx: this.index.embedding_config.context_length },
    }, signal);
    check(response.model === this.settings.model, 'Query embedding response model mismatch');
    check(Array.isArray(response.embeddings) && response.embeddings.length === 1, 'Expected one query embedding');
    const vector = validateVector(response.embeddings[0], this.index.embedding_config.dimensions);
    await this.verifyModel(signal);
    return vector;
  }
}

export async function retrieve(index: EmbeddingIndex, embedder: OllamaEmbedder,
  query: string, topK = 3, signal?: AbortSignal): Promise<SearchResult[]> {
  check(positiveInteger(topK), 'topK must be a positive integer');
  return rankDocuments(index, await embedder.embedQuery(query, signal), topK);
}
