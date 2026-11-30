import { Router } from 'express';
import type { LLMService } from './llm/llm.service.ts';

export function healthRoutes(service: LLMService): Router {
  const router = Router();
  router.get('/health', async (_request, response) => { response.json(await service.health()); });
  return router;
}
