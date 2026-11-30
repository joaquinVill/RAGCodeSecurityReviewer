import express from 'express';
import { fileURLToPath } from 'node:url';
import type { ErrorRequestHandler } from 'express';
import { loadApiConfig } from './config.ts';
import type { ApiConfig } from './config.ts';
import { ApiError } from './errors.ts';
import { healthRoutes } from './health.route-handler.ts';
import { LLMComponent } from './llm/llm.component.ts';
import { llmRoutes } from './llm/llm.route-handler.ts';
import { LLMService } from './llm/llm.service.ts';

export function createApp(config: ApiConfig = loadApiConfig(), fetcher: typeof fetch = fetch) {
  const app = express();
  const service = new LLMService(config, fetcher);
  const component = new LLMComponent(service, config);
  app.disable('x-powered-by');
  app.use((_request, response, next) => { response.set('Cache-Control', 'no-store'); next(); });
  app.use('/api/analyze', (request, _response, next) => {
    if (request.method === 'POST' && !request.is('application/json')) {
      return next(new ApiError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Use Content-Type: application/json.', { stage: 'input_validation' }));
    }
    next();
  });
  app.use(express.json({ limit: '128kb', strict: true, inflate: false }));
  app.use('/api', healthRoutes(service), llmRoutes(component));
  // Only serve the local built UI outside the API namespace.
  const frontend = express.static(fileURLToPath(new URL('../frontend/dist/', import.meta.url)));
  app.use((request, response, next) => {
    if (request.path === '/api' || request.path.startsWith('/api/')) return next();
    frontend(request, response, next);
  });
  app.use((_request, _response, next) => next(new ApiError(404, 'NOT_FOUND', 'API route not found.')));
  const errors: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    let publicError = error instanceof ApiError ? error : undefined;
    const parserError = error as { type?: string; status?: number } | null;
    if (!publicError) {
      if (parserError?.type === 'entity.too.large') publicError = new ApiError(413, 'REQUEST_TOO_LARGE', 'JSON request exceeds the 128kb limit.', { stage: 'input_validation' });
      else if (parserError?.type === 'entity.parse.failed') publicError = new ApiError(400, 'INVALID_JSON', 'Request body must contain valid JSON.', { stage: 'input_validation' });
      else if (parserError?.status === 415) publicError = new ApiError(415, 'UNSUPPORTED_ENCODING', 'Use uncompressed UTF-8 JSON.', { stage: 'input_validation' });
    }
    publicError ??= new ApiError(500, 'INTERNAL_ERROR', 'The backend could not complete the request.');
    if (publicError.status === 429) response.set('Retry-After', '10');
    response.status(publicError.status).json({ error: { code: publicError.code, message: publicError.message,
      ...publicError.diagnostics } });
  };
  app.use(errors);
  return app;
}
