import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createWorker,
  cloverApi,
  extractCloverEvents,
  verifyHmacSignature,
  STATE_COOKIE,
  CLOVER_AUTHORIZE_URL,
  CLOVER_TOKEN_URL,
  CLOVER_API_BASE,
  REWUU_EVENTS_URL,
  INTEGRATION_NAME,
  SHORT_DESCRIPTION,
  LONG_DESCRIPTION,
} from '../src/index.js';
import { scanPublicCopy } from '../scripts/wording-scan.mjs';

const CLIENT_ID = 'clover-client-id-value';
const CLIENT_SECRET = 'clover-client-secret-value';
const SYNC_SECRET = 'rewuu-sync-secret-value';
const AUTH_CODE = 'clover-auth-code-value';
const API_KEY = 'rewuu-api-key-value';
const REDIRECT_URI = 'https://rewuu-clover-app.example.workers.dev/oauth/callback';
const BASE = 'https://rewuu-clover-app.example.workers.dev';

function makeKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
  };
}

function envFor(overrides = {}) {
  return {
    CLOVER_CLIENT_ID: CLIENT_ID,
    CLOVER_CLIENT_SECRET: CLIENT_SECRET,
    CLOVER_WEBHOOK_AUTH_CODE: AUTH_CODE,
    REWUU_SYNC_SECRET: SYNC_SECRET,
    REWUU_API_KEY: API_KEY,
    REDIRECT_URI,
    CLOVER_KV: makeKv(),
    ...overrides,
  };
}

function get(path, headers = {}) {
  return new Request(`${BASE}${path}`, { method: 'GET', headers });
}

function post(path, body, headers = {}) {
  return new Request(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sampleWebhook(type = 'ORDER_CREATED') {
  return {
    appId: 'APP123',
    type,
    createdTime: 1766000000000,
    merchants: {
      M123: {
        orders: {
          ORD1: { id: 'ORD1', currency: 'USD', total: 2500, state: 'OPEN', createdTime: 1766000000000 },
        },
      },
    },
  };
}

async function connectedEnv(overrides = {}) {
  const env = envFor(overrides);
  await env.CLOVER_KV.put(
    'connection:default',
    JSON.stringify({
      merchant_id: 'M123',
      merchant_name: 'Rewuu Store',
      access_token: 'clover-access-token',
      refresh_token: 'clover-refresh-token',
    }),
  );
  return env;
}

test('GET /health returns ok JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/health'), envFor());
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: 'rewuu-clover-app' });
});

test('GET / install page links to Rewuu, privacy, terms and oauth start', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/'), envFor());
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /Rewuu Feedback Forms/);
  assert.match(body, /https:\/\/rewuu\.com/);
  assert.match(body, /href="\/privacy"/);
  assert.match(body, /href="\/terms"/);
  assert.match(body, /href="\/oauth\/start"/);
  assert.match(body, /Connect to Clover/);
});

test('GET /privacy and /terms return pages', async () => {
  const worker = createWorker();
  const privacy = await worker.fetch(get('/privacy'), envFor());
  assert.equal(privacy.status, 200);
  const privacyBody = await privacy.text();
  assert.match(privacyBody, /https:\/\/rewuu\.com\/privacy/);

  const terms = await worker.fetch(get('/terms'), envFor());
  assert.equal(terms.status, 200);
  const termsBody = await terms.text();
  assert.match(termsBody, /https:\/\/rewuu\.com\/terms/);
});

test('GET /oauth/start redirects to Clover authorize with state cookie', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor());
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('location'));
  assert.equal(`${location.origin}${location.pathname}`, CLOVER_AUTHORIZE_URL);
  assert.equal(location.searchParams.get('client_id'), CLIENT_ID);
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('redirect_uri'), REDIRECT_URI);
  const state = location.searchParams.get('state');
  assert.ok(state && state.length >= 32);
  const cookie = response.headers.get('set-cookie');
  assert.match(cookie, new RegExp(`^${STATE_COOKIE}=${state};`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
});

test('GET /oauth/start without client id returns 503', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor({ CLOVER_CLIENT_ID: '' }));
  assert.equal(response.status, 503);
});

test('GET /oauth/callback rejects mismatched state', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url) => {
      calls.push(url);
      return jsonResponse({});
    },
  });
  const request = get('/oauth/callback?code=abc&state=query-state', {
    cookie: `${STATE_COOKIE}=cookie-state`,
  });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 400);
  assert.equal(calls.length, 0);
});

test('GET /oauth/callback exchanges code, reads merchant, stores connection', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      if (url === CLOVER_TOKEN_URL) {
        return jsonResponse({
          access_token: 'clover-access-token',
          access_token_expiration: 1766003600000,
          refresh_token: 'clover-refresh-token',
          refresh_token_expiration: 1768600000000,
        });
      }
      if (url === `${CLOVER_API_BASE}/merchants/current`) {
        return jsonResponse({ id: 'M123', name: 'Rewuu Store' });
      }
      return jsonResponse({}, 404);
    },
  });
  const env = envFor();
  const request = get('/oauth/callback?code=clover-code&state=state-1', {
    cookie: `${STATE_COOKIE}=state-1`,
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /connected to Clover/i);
  assert.match(body, /Rewuu Store/);
  assert.match(body, /Rewuu Feedback Forms link/);

  const tokenCall = calls.find((call) => call.url === CLOVER_TOKEN_URL);
  assert.ok(tokenCall, 'token endpoint called');
  assert.equal(tokenCall.init.method, 'POST');
  assert.equal(tokenCall.init.headers['content-type'], 'application/x-www-form-urlencoded');
  const params = new URLSearchParams(tokenCall.init.body);
  assert.equal(params.get('client_id'), CLIENT_ID);
  assert.equal(params.get('client_secret'), CLIENT_SECRET);
  assert.equal(params.get('code'), 'clover-code');

  const merchantCall = calls.find((call) => call.url === `${CLOVER_API_BASE}/merchants/current`);
  assert.ok(merchantCall, 'merchant endpoint called');
  assert.equal(merchantCall.init.headers.authorization, 'Bearer clover-access-token');

  const stored = JSON.parse(env.CLOVER_KV.store.get('connection:default'));
  assert.equal(stored.access_token, 'clover-access-token');
  assert.equal(stored.refresh_token, 'clover-refresh-token');
  assert.equal(stored.merchant_id, 'M123');
  assert.equal(stored.merchant_name, 'Rewuu Store');
  const byMerchant = JSON.parse(env.CLOVER_KV.store.get('connection:M123'));
  assert.equal(byMerchant.merchant_id, 'M123');
});

test('GET /oauth/callback returns 502 when Clover declines the token', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ error: 'invalid_grant' }, 400),
  });
  const request = get('/oauth/callback?code=clover-code&state=s', { cookie: `${STATE_COOKIE}=s` });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 502);
});

test('cloverApi posts JSON with Bearer auth', async () => {
  const calls = [];
  const result = await cloverApi({
    path: '/merchants/M123/orders',
    method: 'POST',
    accessToken: 'tok',
    body: { note: 'test' },
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ ok: true });
    },
  });
  assert.equal(calls[0].url, `${CLOVER_API_BASE}/merchants/M123/orders`);
  assert.equal(calls[0].init.headers.authorization, 'Bearer tok');
  assert.equal(calls[0].init.headers['content-type'], 'application/json');
  assert.deepEqual(JSON.parse(calls[0].init.body), { note: 'test' });
  assert.equal(result.data.ok, true);
});

test('extractCloverEvents flattens order events', () => {
  const events = extractCloverEvents(sampleWebhook());
  assert.equal(events.length, 1);
  assert.equal(events[0].source, 'clover');
  assert.equal(events[0].entity_type, 'order');
  assert.equal(events[0].entity_id, 'ORD1');
  assert.equal(events[0].merchant_id, 'M123');
  assert.equal(events[0].event_type, 'clover.order_created');
  assert.equal(events[0].data.total, 2500);
  assert.equal(events[0].occurred_at, new Date(1766000000000).toISOString());
});

test('extractCloverEvents ignores non order/payment events', () => {
  assert.deepEqual(extractCloverEvents({ type: 'INVENTORY_UPDATED', merchants: {} }), []);
});

test('POST /webhooks/clover fails closed when no secret is configured', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook()),
    envFor({ CLOVER_WEBHOOK_AUTH_CODE: '', REWUU_SYNC_SECRET: '' }),
  );
  assert.equal(response.status, 503);
});

test('POST /webhooks/clover rejects a wrong auth code', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook(), { 'x-clover-auth': 'nope' }),
    envFor(),
  );
  assert.equal(response.status, 401);
});

test('POST /webhooks/clover completes the Clover verification handshake', async () => {
  const worker = createWorker();
  const env = envFor({ CLOVER_WEBHOOK_AUTH_CODE: '', REWUU_SYNC_SECRET: '' });
  const response = await worker.fetch(
    post('/webhooks/clover', { verificationCode: 'verify-code-123' }),
    env,
  );
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.verified, true);
  assert.equal(env.CLOVER_KV.store.get('clover:verification_code'), 'verify-code-123');
});

test('POST /webhooks/clover accepts the Clover Auth Code header and forwards events', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({ ok: true }, 201);
    },
  });
  const env = await connectedEnv();
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook(), { 'x-clover-auth': AUTH_CODE }),
    env,
  );
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.forwarded, 1);

  const call = calls.find((entry) => entry.url === REWUU_EVENTS_URL);
  assert.ok(call, 'Rewuu events endpoint called');
  assert.equal(call.init.method, 'POST');
  assert.equal(call.init.headers.authorization, `Bearer ${API_KEY}`);
  const payload = JSON.parse(call.init.body);
  assert.equal(payload.source, 'clover');
  assert.equal(payload.entity_type, 'order');
  assert.equal(payload.entity_id, 'ORD1');
  assert.equal(payload.merchant_id, 'M123');
  assert.equal(payload.clover_event_type, 'ORDER_CREATED');
});

test('POST /webhooks/clover accepts a valid Bearer sync secret', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({ ok: true });
    },
  });
  const env = await connectedEnv();
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook('PAYMENT_CREATED'), { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.forwarded, 1);
  assert.equal(calls.length, 1);
});

test('POST /webhooks/clover accepts a valid HMAC signature', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({ ok: true });
    },
  });
  const env = await connectedEnv();
  const payload = JSON.stringify(sampleWebhook());
  const signature = await hmacHex(SYNC_SECRET, payload);
  const response = await worker.fetch(
    post('/webhooks/clover', payload, { 'x-rewuu-signature': `sha256=${signature}` }),
    env,
  );
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.forwarded, 1);
  assert.equal(calls.length, 1);
});

test('POST /webhooks/clover ignores non order/payment events', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({ ok: true });
    },
  });
  const response = await worker.fetch(
    post('/webhooks/clover', { type: 'INVENTORY_UPDATED', merchants: { M123: {} } }, { 'x-clover-auth': AUTH_CODE }),
    envFor(),
  );
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.forwarded, 0);
  assert.equal(data.ignored, true);
  assert.equal(calls.length, 0);
});

test('POST /webhooks/clover returns 503 when REWUU_API_KEY is missing', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook(), { 'x-clover-auth': AUTH_CODE }),
    envFor({ REWUU_API_KEY: '' }),
  );
  assert.equal(response.status, 503);
});

test('POST /webhooks/clover surfaces a Rewuu API error', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ error: 'Invalid API key' }, 401),
  });
  const response = await worker.fetch(
    post('/webhooks/clover', sampleWebhook(), { 'x-clover-auth': AUTH_CODE }),
    envFor(),
  );
  assert.equal(response.status, 502);
  const data = await response.json();
  assert.equal(data.ok, false);
  assert.match(data.error, /Invalid API key/);
});

test('verifyHmacSignature rejects malformed signatures', async () => {
  assert.equal(await verifyHmacSignature(SYNC_SECRET, 'x', 'sha256=zz'), false);
  assert.equal(await verifyHmacSignature('', 'x', 'sha256=zz'), false);
});

test('listing copy stays within Clover form limits', () => {
  assert.equal(INTEGRATION_NAME, 'Rewuu Feedback Forms');
  assert.ok(SHORT_DESCRIPTION.length <= 200, `short description is ${SHORT_DESCRIPTION.length} chars`);
  assert.ok(LONG_DESCRIPTION.length <= 250, `long description is ${LONG_DESCRIPTION.length} chars`);
});

test('unknown routes return 404 JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/nope'), envFor());
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { ok: false, error: 'Not found' });
});

test('public copy has no banned phrases', async () => {
  const findings = await scanPublicCopy(new URL('..', import.meta.url).pathname);
  assert.deepEqual(findings, []);
});
