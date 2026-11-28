import http from 'node:http';
import crypto from 'node:crypto';

const PORT = Number.parseInt(process.env.PORT ?? '9999', 10);
const MAX_DELIVERIES = 200;

/** @type {Array<{ id: string; receivedAt: string; method: string; path: string; headers: Record<string, string | string[] | undefined>; rawBody: string; parsedBody: unknown }>} */
const deliveries = [];

function sendJSON(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);

  if (req.method === 'GET' && url.pathname === '/healthz') {
    return sendJSON(res, 200, { status: 'ok', count: deliveries.length });
  }

  if (req.method === 'GET' && url.pathname === '/deliveries') {
    return sendJSON(res, 200, {
      count: deliveries.length,
      deliveries,
    });
  }

  if (req.method === 'DELETE' && url.pathname === '/deliveries') {
    deliveries.length = 0;
    return sendJSON(res, 200, { cleared: true });
  }

  if (req.method === 'POST' && (url.pathname === '/hook' || url.pathname.startsWith('/hook/'))) {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const rawBuffer = Buffer.concat(chunks);
      const rawBody = rawBuffer.toString('utf8');
      let parsedBody = null;
      try {
        parsedBody = rawBody ? JSON.parse(rawBody) : null;
      } catch {
        parsedBody = null;
      }

      const record = {
        id: crypto.randomUUID(),
        receivedAt: new Date().toISOString(),
        method: req.method,
        path: url.pathname,
        headers: req.headers,
        rawBody,
        parsedBody,
      };
      deliveries.push(record);
      if (deliveries.length > MAX_DELIVERIES) {
        deliveries.shift();
      }

      return sendJSON(res, 200, { ok: true, id: record.id });
    });
    return;
  }

  return sendJSON(res, 404, { error: 'not_found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[webhook-sink] listening on 0.0.0.0:${PORT}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
