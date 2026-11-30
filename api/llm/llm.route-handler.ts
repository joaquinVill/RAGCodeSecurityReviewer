import { Router } from 'express';
import type { LLMComponent } from './llm.component.ts';

export function llmRoutes(component: LLMComponent): Router {
  const router = Router();
  router.post('/analyze', async (request, response) => {
    const report = await component.analyze(request.body);
    response.json(report);
  });
  return router;
}
