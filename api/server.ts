import { existsSync } from 'node:fs';
import { createApp } from './app.ts';
import { loadApiConfig } from './config.ts';

if (existsSync('.env')) process.loadEnvFile('.env');

const config = loadApiConfig();
const app = createApp(config);
const server = app.listen(config.port, config.host, () => {
  if (server.address()) console.log('Security Reviewer API listening on ' + config.host + ':' + config.port +
    ' using ollama/' + config.analysisModel + ' for generation');
});
server.requestTimeout = 10000; // Request upload timeout; model calls have their own explicit timeout.
server.on('error', error => { console.error(`API startup failed: ${error.message}`); process.exitCode = 1; });
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => server.close());
}
