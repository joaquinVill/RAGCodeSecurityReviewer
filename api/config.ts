import { resolve } from 'node:path';
import { localOrigin, ROOT } from '../retrieval/retriever.ts';

export interface ApiConfig {
  port: number;
  host: string;
  endpoint: string;
  analysisModel: string;
  embeddingModel: string;
  contextLength: number;
  maxOutputTokens: number;
  temperature: number;
  timeoutMs: number;
  healthTimeoutMs: number;
  maxCodeBytes: number;
  evidenceBytes: number;
  retrievalConfigPath?: string;
  indexPath?: string;
  documentsPath?: string;
}

export function loadApiConfig(env: NodeJS.ProcessEnv = process.env): ApiConfig {
  function integer(name: string, fallback: number, maximum: number): number {
    const value = Number(env[name] ?? fallback);
    if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
      throw new Error(`Invalid ${name} configuration`);
    }
    return value;
  }
  function model(name: string, fallback: string) {
    const value = env[name] ?? fallback;
    if (!/^[a-zA-Z0-9_./-]+:[a-zA-Z0-9_.-]+$/.test(value) || value.endsWith(':cloud')) {
      throw new Error(`Invalid local model name for ${name}; use an explicit tag`);
    }
    return value;
  }
  const temperature = Number(env.ANALYSIS_TEMPERATURE ?? 0);
  if (!Number.isFinite(temperature) || temperature < 0 || temperature > 1) throw new Error('Invalid ANALYSIS_TEMPERATURE');
  const endpoint = env.OLLAMA_ENDPOINT ?? 'http://127.0.0.1:11434';
  const host = env.HOST ?? '127.0.0.1';
  if (!['127.0.0.1', '::1'].includes(host)) throw new Error('Invalid HOST');
  const config: ApiConfig = {
    host,
    port: integer('PORT', 3000, 65535),
    endpoint: localOrigin(endpoint),
    analysisModel: model('ANALYSIS_MODEL', 'qwen2.5-coder:14b'),
    embeddingModel: model('EMBEDDING_MODEL', 'qwen3-embedding:0.6b'),
    contextLength: integer('ANALYSIS_CONTEXT_LENGTH', 32768, 32768),
    maxOutputTokens: integer('ANALYSIS_MAX_OUTPUT_TOKENS', 2048, 8192),
    temperature,
    timeoutMs: integer('OLLAMA_TIMEOUT_MS', 300000, 600000),
    healthTimeoutMs: integer('HEALTH_TIMEOUT_MS', 5000, 30000),
    maxCodeBytes: integer('MAX_CODE_BYTES', 12000, 32000),
    evidenceBytes: integer('EVIDENCE_BYTES_PER_DOCUMENT', 4000, 12000),
    retrievalConfigPath: env.RETRIEVAL_CONFIG ? resolve(ROOT, env.RETRIEVAL_CONFIG) : undefined,
    indexPath: env.CWE_INDEX_PATH ? resolve(ROOT, env.CWE_INDEX_PATH) : undefined,
    documentsPath: env.CWE_DOCUMENTS_PATH ? resolve(ROOT, env.CWE_DOCUMENTS_PATH) : undefined,
  };
  if (config.contextLength <= config.maxOutputTokens + 2048) {
    throw new Error('Analysis context is too small for output reserve');
  }
  return config;
}
