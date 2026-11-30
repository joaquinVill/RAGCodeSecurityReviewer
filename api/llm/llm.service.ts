import { resolve } from 'node:path';
import { loadIndex, loadSettings, OllamaEmbedder, retrieve, ROOT } from '../../retrieval/retriever.ts';
import type { EmbeddingIndex, SearchResult, Settings } from '../../retrieval/retriever.ts';
import type { ApiConfig } from '../config.ts';
import { ApiError } from '../errors.ts';
import { LANGUAGES } from '../languages.ts';
export interface Message { role: 'system' | 'user'; content: string }
interface InstalledModel { name: string; digest: string; details?: Record<string, unknown> }
export interface Generation {
  value: unknown;
  model: string;
  model_digest: string | null;
  quantization: unknown;
  ollama_version: string | null;
  prompt_eval_count: unknown;
}
interface RagResources { index: EmbeddingIndex; settings: Settings; embedder: OllamaEmbedder }
function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** All model communication enters here; semantic query embedding reuses the existing retriever. */
export class LLMService {
  readonly config: ApiConfig;
  readonly fetcher: typeof fetch;
  private ragPromise?: Promise<RagResources>;

  constructor(config: ApiConfig, fetcher: typeof fetch = fetch) {
    this.config = config;
    this.fetcher = fetcher;
  }

  private async request(path: string, payload?: unknown, timeout = this.config.timeoutMs, deadline?: AbortSignal): Promise<Record<string, unknown>> {
    const signal = AbortSignal.any([AbortSignal.timeout(timeout), ...(deadline ? [deadline] : [])]);
    try {
      const response = await this.fetcher(this.config.endpoint + path, {
        method: payload === undefined ? 'GET' : 'POST', redirect: 'error', signal,
        headers: { 'Content-Type': 'application/json' },
        body: payload === undefined ? undefined : JSON.stringify(payload),
      });
      if (!response.ok) {
        if (response.status === 404) throw new ApiError(503, 'MODEL_UNAVAILABLE', 'The configured local model is not available in Ollama.');
        throw new ApiError(502, 'OLLAMA_ERROR', 'The local Ollama service could not complete the request.');
      }
      const body: unknown = await response.json();
      if (!object(body) || body.error) throw new ApiError(502, 'INVALID_MODEL_OUTPUT', 'Ollama returned an invalid response.',
        { reason_code: 'INVALID_OLLAMA_RESPONSE' });
      return body;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (signal.aborted) throw new ApiError(504, 'OLLAMA_TIMEOUT', 'The local model request timed out.');
      if (error instanceof TypeError && error.message === 'fetch failed') {
        throw new ApiError(503, 'OLLAMA_UNAVAILABLE', 'The local Ollama service is unavailable.');
      }
      throw new ApiError(502, 'INVALID_MODEL_OUTPUT', 'Ollama returned an invalid JSON response.',
        { reason_code: 'MALFORMED_OLLAMA_JSON' });
    }
  }

  private modelFromTags(tags: Record<string, unknown>, name: string): InstalledModel {
    const models = tags.models;
    if (!Array.isArray(models)) throw new ApiError(502, 'OLLAMA_ERROR', 'Ollama returned an invalid model list.');
    const model = models.find(m => object(m) && m.name === name);
    if (!object(model) || typeof model.digest !== 'string' || !model.digest || model.remote_host || model.remote_model) {
      throw new ApiError(503, 'MODEL_UNAVAILABLE', 'A configured downloaded local model is unavailable.');
    }
    return model as unknown as InstalledModel;
  }

  async ragResources(): Promise<RagResources> {
    if (!this.ragPromise) {
      this.ragPromise = (async () => {
        try {
          const settings = await loadSettings(this.config.retrievalConfigPath);
          const index = await loadIndex(this.config.indexPath ?? resolve(ROOT, settings.index_path),
            this.config.documentsPath ?? resolve(ROOT, settings.source_documents_path));
          const configured = { ...settings, endpoint: this.config.endpoint,
            model: this.config.embeddingModel, timeout_ms: this.config.timeoutMs };
          return { index, settings: configured,
            embedder: new OllamaEmbedder(index, configured, this.fetcher) };
        } catch {
          throw new ApiError(503, 'RAG_UNAVAILABLE', 'The CWE embedding index is missing, invalid, or incompatible with the configured embedding model.');
        }
      })();
    }
    try { return await this.ragPromise; }
    catch (error) { this.ragPromise = undefined; throw error; }
  }

  async health() {
    let rag: RagResources | undefined;
    try { rag = await this.ragResources(); } catch { /* Report degraded status without exposing paths. */ }
    let reachable = false, analysisAvailable = false, embeddingAvailable = false, digestMatches: boolean | null = null;
    try {
      const tags = await this.request('/api/tags', undefined, this.config.healthTimeoutMs);
      reachable = true;
      try { this.modelFromTags(tags, this.config.analysisModel); analysisAvailable = true; } catch { /* unavailable */ }
      try {
        const embedding = this.modelFromTags(tags, this.config.embeddingModel);
        embeddingAvailable = true;
        if (rag) digestMatches = embedding.digest === rag.index.embedding_config.model_digest;
      } catch { /* unavailable */ }
    } catch { /* Health stays available while local inference is down. */ }
    const ready = Boolean(rag && reachable && analysisAvailable && embeddingAvailable && digestMatches);
    return { status: ready ? 'ok' : 'degraded',
      max_code_bytes: this.config.maxCodeBytes,
      supported_languages: Object.entries(LANGUAGES).map(([value, label]) => ({ value, label })),
      llm: { provider: 'ollama' as const, model: this.config.analysisModel,
        verification: analysisAvailable ? 'available' : 'unavailable' },
      ollama: { reachable, analysis_model: this.config.analysisModel, embedding_model: this.config.embeddingModel,
        analysis_model_available: analysisAvailable, embedding_model_available: embeddingAvailable,
        embedding_digest_matches_index: digestMatches },
      rag: { ready: Boolean(rag), document_count: rag?.index.documents.length ?? 0 },
    };
  }

  async generate(messages: Message[], schema: object, deadline?: AbortSignal): Promise<Generation> {
    // UTF-8 byte length conservatively bounds byte-level BPE input tokens. Reserve
    // additional room for chat-template tokens and the full configured output.
    const inputBytes = Buffer.byteLength(JSON.stringify(messages), 'utf8');
    if (inputBytes + this.config.maxOutputTokens + 1024 > this.config.contextLength) {
      throw new ApiError(413, 'CONTEXT_LIMIT', 'The code and evidence exceed the configured analysis context budget. Submit a smaller snippet.');
    }
    const installed = this.modelFromTags(await this.request('/api/tags', undefined, undefined, deadline), this.config.analysisModel);
    const version = await this.request('/api/version', undefined, undefined, deadline);
    if (typeof version.version !== 'string') throw new ApiError(502, 'OLLAMA_ERROR', 'Ollama version metadata is unavailable.');
    const response = await this.request('/api/chat', {
      model: this.config.analysisModel, messages, format: schema, stream: false,
      options: { num_ctx: this.config.contextLength, num_predict: this.config.maxOutputTokens,
        temperature: this.config.temperature, seed: 0 },
    }, undefined, deadline);
    function invalidResponse(reason_code: string): never {
      throw new ApiError(502, 'INVALID_MODEL_OUTPUT', 'The model returned an incomplete or invalid response.', { reason_code });
    }
    if (response.model !== this.config.analysisModel) invalidResponse('RESPONSE_MODEL_MISMATCH');
    if (response.done !== true) invalidResponse('INCOMPLETE_MODEL_RESPONSE');
    if (response.done_reason === 'length') invalidResponse('MODEL_OUTPUT_TRUNCATED');
    if (!object(response.message) || typeof response.message.content !== 'string') invalidResponse('MISSING_MODEL_CONTENT');
    if (response.message.content.length > 100000) invalidResponse('MODEL_CONTENT_TOO_LARGE');
    if (Array.isArray(response.message.tool_calls) && response.message.tool_calls.length > 0) invalidResponse('UNEXPECTED_TOOL_CALLS');
    const after = this.modelFromTags(await this.request('/api/tags', undefined, undefined, deadline), this.config.analysisModel);
    if (installed.digest !== after.digest) throw new ApiError(503, 'MODEL_CHANGED', 'The analysis model changed during inference. Retry with a stable local model.');
    let value: unknown;
    try { value = JSON.parse(response.message.content); }
    catch { throw new ApiError(502, 'INVALID_MODEL_OUTPUT', 'The model did not return valid JSON.',
      { reason_code: 'MALFORMED_MODEL_JSON' }); }
    return { value, model: this.config.analysisModel, model_digest: installed.digest,
      quantization: installed.details?.quantization_level ?? null,
      ollama_version: version.version, prompt_eval_count: response.prompt_eval_count ?? null };
  }

  async retrieveEvidence(query: string, deadline?: AbortSignal): Promise<SearchResult[]> {
    const resources = await this.ragResources();
    try { return await retrieve(resources.index, resources.embedder, query, 3, deadline); }
    catch (error) {
      const message = (error as Error).message;
      if (/timed out|timeout|aborted/i.test(message)) throw new ApiError(504, 'OLLAMA_TIMEOUT', 'The local embedding request timed out.');
      if (/unavailable|fetch failed|connect/i.test(message)) throw new ApiError(503, 'OLLAMA_UNAVAILABLE', 'The local Ollama embedding service is unavailable.');
      if (/digest|installed|models differ/i.test(message)) throw new ApiError(503, 'RAG_UNAVAILABLE', 'The installed embedding model does not match the saved CWE index.');
      throw new ApiError(502, 'RETRIEVAL_FAILED', 'The local embedding service returned invalid retrieval data.');
    }
  }
}
