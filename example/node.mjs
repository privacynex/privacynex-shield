/** Run locally with npm run demo:node. No Cloudflare account required. */
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import { createShieldHandler } from 'privacynex-shield/fetch';

const origin = new URL('http://127.0.0.1:8788');
const clientIP = 'X-Shield-Client-IP';
const assets = new Map([
  ['/pnx-shield/shield.js', await readFile(new URL('../dist/shield.js', import.meta.url))],
  ['/pnx-shield/pow-worker.js', await readFile(new URL('../dist/pow-worker.js', import.meta.url))],
]);

function app(request) {
  const path = new URL(request.url).pathname;
  if (request.method !== 'GET') return new Response(null, { status: 405 });
  if (assets.has(path)) {
    return new Response(assets.get(path), { headers: { 'Content-Type': 'text/javascript' } });
  }
  if (path !== '/') return new Response(null, { status: 404 });
  return new Response('<!doctype html><title>Shield</title><h1>Welcome to your Node.js page.</h1>', {
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

const handle = createShieldHandler(app, {
  SHIELD_SECRET: randomBytes(32).toString('hex'),
  SHIELD_CLIENT_IP_HEADER: clientIP,
});

const server = createServer(async (req, res) => {
  try {
    if (req.headers.host !== origin.host || !req.url?.startsWith('/') || req.url.startsWith('//')) {
      res.writeHead(400).end();
      return;
    }
    const url = new URL(req.url, origin);
    if (url.origin !== origin.origin) {
      res.writeHead(400).end();
      return;
    }
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (typeof value === 'string') headers.set(name, value);
    }
    // Never use an address supplied by the browser.
    headers.set(clientIP, req.socket.remoteAddress || '');
    const request = new Request(url, {
      method: req.method, headers,
      ...(req.method === 'POST' && { body: Readable.toWeb(req), duplex: 'half' }),
    });
    const response = await handle(request);
    for (const [name, value] of response.headers) {
      if (name !== 'set-cookie') res.setHeader(name, value);
    }
    const cookies = response.headers.getSetCookie();
    if (cookies.length) res.setHeader('Set-Cookie', cookies);
    res.writeHead(response.status);
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    if (!res.headersSent) res.writeHead(500);
    res.end();
  }
});
server.listen(Number(origin.port), origin.hostname, () => console.log('Open', origin.href));
