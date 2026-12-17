import { createServer } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 3000);
const publicUrl = new URL(process.env.PUBLIC_URL ?? `http://localhost:${port}`);
const demoPassword = process.env.DEMO_PASSWORD;
if (!demoPassword || demoPassword.length < 12) {
  console.error('Set DEMO_PASSWORD (at least 12 characters) for the demo users.');
  process.exit(1);
}

const app = createApp({ publicUrl, demoPassword });
const server = createServer(toNodeHandler(app, { onerror: (err) => console.error(err) }));
server.listen(port, () => console.error(`notes MCP server on ${app.mcpUrl.href} (listening on :${port})`));

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => server.close(() => void app.close().then(() => process.exit(0))));
}
