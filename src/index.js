/**
 * Rewuu Feedback Forms — Clover App Market integration (Cloudflare Worker, zero dependencies).
 *
 * Public OAuth 2.0 merchant app for Clover:
 *   GET  /health            Health check.
 *   GET  /                  Landing / install page.
 *   GET  /privacy           Short privacy notice.
 *   GET  /terms             Short terms notice.
 *   GET  /oauth/start       Sets a CSRF state cookie and redirects to Clover's authorize URL.
 *   GET  /oauth/callback    Verifies state, exchanges the code for tokens, reads the merchant,
 *                           stores the connection in KV and shows a confirmation page.
 *   POST /webhooks/clover   Verifies the Clover webhook (fail-closed) and forwards order and
 *                           payment events to Rewuu Feedback Forms.
 *
 * Secrets (set with `wrangler secret put`, never committed):
 *   CLOVER_CLIENT_ID          OAuth 2.0 client ID from the Clover developer dashboard
 *   CLOVER_CLIENT_SECRET      OAuth 2.0 client secret from the Clover developer dashboard
 *   CLOVER_WEBHOOK_AUTH_CODE  Clover Auth Code shown in the app's Webhooks settings
 *   REWUU_SYNC_SECRET         Shared secret for the Rewuu sync webhook (Bearer or HMAC-SHA256)
 *   REWUU_API_KEY             API key for https://rewuu.com/api/rest/v1/events
 */

export const SERVICE_NAME = 'rewuu-clover-app';
export const APP_NAME = 'Rewuu Feedback Forms';
export const CATEGORY = 'AI customer feedback software';

export const REWUU_SITE_URL = 'https://rewuu.com';
export const REWUU_PRIVACY_URL = 'https://rewuu.com/privacy';
export const REWUU_TERMS_URL = 'https://rewuu.com/terms';
export const REWUU_EVENTS_URL = 'https://rewuu.com/api/rest/v1/events';
export const GITHUB_REPO_URL = 'https://github.com/madashti23/rewuu-clover-app';

export const CLOVER_AUTHORIZE_URL = 'https://www.clover.com/oauth/authorize';
export const CLOVER_TOKEN_URL = 'https://www.clover.com/oauth/token';
export const CLOVER_API_BASE = 'https://api.clover.com/v3';

export const STATE_COOKIE = 'rewuu_clover_state';
export const STATE_TTL_SECONDS = 600;

export const INTEGRATION_NAME = 'Rewuu Feedback Forms';
export const SHORT_DESCRIPTION =
  'Rewuu Feedback Forms is AI customer feedback software that sends a feedback form link when a Clover order is completed.';
export const LONG_DESCRIPTION =
  'Connect Rewuu Feedback Forms to Clover with OAuth 2.0. When an order or payment is completed in Clover, Rewuu can send the customer a Rewuu Feedback Forms link so they can share their experience in their own words.';

const MAX_EVENTS_PER_REQUEST = 25;
const MAX_FIELD_LENGTH = 300;

const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// Fallback connection store used only when no KV binding is configured.
const memoryStore = new Map();

function getStore(env) {
  if (env.CLOVER_KV && typeof env.CLOVER_KV.get === 'function') return env.CLOVER_KV;
  return {
    async get(key) {
      return memoryStore.has(key) ? memoryStore.get(key) : null;
    },
    async put(key, value) {
      memoryStore.set(key, value);
    },
  };
}

function json(data, { status = 200 } = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function html(markup, status = 200, extraHeaders = {}) {
  return new Response(markup, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': PAGE_CSP,
      ...extraHeaders,
    },
  });
}

function redirect(location, extraHeaders = {}) {
  return new Response(null, {
    status: 302,
    headers: { location, 'cache-control': 'no-store', ...extraHeaders },
  });
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function randomHex(bytes = 24) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const x = String(a ?? '');
  const y = String(b ?? '');
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

function textEncoder() {
  return new TextEncoder();
}

/** Verify an HMAC-SHA256 hex signature (optionally prefixed with "sha256="). */
export async function verifyHmacSignature(secret, bodyText, signatureHeader) {
  if (!secret || !signatureHeader) return false;
  const provided = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(provided)) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder().encode(bodyText)));
  const expected = Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(provided, expected);
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

function stateCookie(value) {
  return `${STATE_COOKIE}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=${STATE_TTL_SECONDS}`;
}

function clearStateCookie() {
  return `${STATE_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=0`;
}

function redirectUriFor(request, env) {
  return env.REDIRECT_URI || `${new URL(request.url).origin}/oauth/callback`;
}

const PAGE_STYLE = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         background: #f6f7fb; color: #16181d; line-height: 1.55; }
  main { max-width: 700px; margin: 0 auto; padding: 48px 20px 64px; }
  .card { background: #fff; border: 1px solid #e4e6eb; border-radius: 18px; padding: 32px; box-shadow: 0 12px 32px rgba(20, 24, 40, 0.06); }
  h1 { margin: 0 0 12px; font-size: 28px; line-height: 1.2; letter-spacing: -0.02em; }
  h2 { margin: 22px 0 8px; font-size: 17px; }
  p { margin: 0 0 14px; color: #3a3f4b; }
  ol, ul { margin: 0 0 18px; padding-left: 20px; color: #3a3f4b; }
  li { margin-bottom: 6px; }
  .btn { display: inline-block; margin: 10px 8px 6px 0; padding: 12px 20px; border-radius: 12px; border: 1px solid #d0d5dd;
         background: #fff; color: #16181d; font-weight: 600; font-size: 15px; cursor: pointer; text-decoration: none; }
  .btn.primary { background: #16181d; border-color: #16181d; color: #fff; }
  .muted { color: #6b7280; font-size: 14px; }
  .brand { display: inline-flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 700; font-size: 15px; color: #16181d; }
  .brand-badge { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 9px; background: #16181d; color: #fff; font-weight: 800; font-size: 16px; }
  a { color: #3730a3; }
  footer { margin-top: 24px; color: #6b7280; font-size: 14px; }
`;

function footer() {
  return `<footer>Rewuu Feedback Forms — ${CATEGORY} · <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></footer>`;
}

function landingPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rewuu Feedback Forms for Clover</title>
<meta name="description" content="AI customer feedback software for Clover.">
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms for Clover</h1>
    <p>AI customer feedback software for Clover. Connect your Clover merchant account with OAuth 2.0 so completed orders can trigger a Rewuu Feedback Forms link.</p>
    <h2>How it works</h2>
    <ol>
      <li>Click <strong>Connect to Clover</strong> and approve the OAuth 2.0 connection for your merchant account.</li>
      <li>Rewuu Feedback Forms receives order and payment events from Clover when an order is completed.</li>
      <li>Rewuu can then send the customer a link to a Rewuu Feedback Forms form so they can share their experience in their own words.</li>
    </ol>
    <a class="btn primary" href="/oauth/start">Connect to Clover</a>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
    <p class="muted" style="margin-top:16px">You can disconnect Rewuu Feedback Forms from your Clover account at any time.</p>
  </div>
  ${footer()}
</main>
</body>
</html>`);
}

function messagePage({ title, heading, message, status = 200 }) {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(message)}</p>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
  </div>
  ${footer()}
</main>
</body>
</html>`, status);
}

function privacyPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Privacy — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Privacy</h1>
    <p>Rewuu Feedback Forms connects to your Clover merchant account with OAuth 2.0. The connection stores an access token and basic merchant details so order and payment events can be forwarded to Rewuu Feedback Forms.</p>
    <p>Read the full policy at <a href="${REWUU_PRIVACY_URL}">${REWUU_PRIVACY_URL}</a>.</p>
    <a class="btn" href="/">Back to Rewuu Feedback Forms</a>
  </div>
  ${footer()}
</main>
</body>
</html>`);
}

function termsPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Terms — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Terms</h1>
    <p>Rewuu Feedback Forms is provided under the terms published at <a href="${REWUU_TERMS_URL}">${REWUU_TERMS_URL}</a>.</p>
    <p>You can disconnect the Clover connection at any time from your Clover merchant dashboard.</p>
    <a class="btn" href="/">Back to Rewuu Feedback Forms</a>
  </div>
  ${footer()}
</main>
</body>
</html>`);
}

function connectedPage({ merchantName, merchantId }) {
  const merchant = merchantName
    ? `<strong>${escapeHtml(merchantName)}</strong>${merchantId ? ` (merchant ${escapeHtml(merchantId)})` : ''}`
    : merchantId
      ? `merchant <strong>${escapeHtml(merchantId)}</strong>`
      : 'your Clover merchant account';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connected — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms is connected to Clover</h1>
    <p>Connected to ${merchant}. Completed orders in Clover can now trigger a Rewuu Feedback Forms link.</p>
    <h2>How completed orders trigger a Rewuu Feedback Forms link</h2>
    <ol>
      <li>When a customer's order is completed in Clover, Clover sends an order or payment event to this integration.</li>
      <li>Rewuu Feedback Forms receives the event and matches it to your connected merchant account.</li>
      <li>Rewuu Feedback Forms can then send the customer a link to your feedback form, where they share their experience in their own words.</li>
    </ol>
    <p class="muted">You can disconnect Rewuu Feedback Forms from your Clover account at any time.</p>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
  </div>
  ${footer()}
</main>
</body>
</html>`;
}

function handleHealth() {
  return json({ ok: true, service: SERVICE_NAME });
}

function handleOauthStart(request, env) {
  const clientId = env.CLOVER_CLIENT_ID;
  if (!clientId) {
    return messagePage({
      title: 'Not configured',
      heading: 'Clover connection is not configured yet',
      message: 'The CLOVER_CLIENT_ID setting is missing. Please try again later.',
      status: 503,
    });
  }
  const state = randomHex(24);
  const redirectUri = redirectUriFor(request, env);
  const authorize = new URL(CLOVER_AUTHORIZE_URL);
  authorize.searchParams.set('response_type', 'code');
  authorize.searchParams.set('client_id', clientId);
  authorize.searchParams.set('redirect_uri', redirectUri);
  authorize.searchParams.set('state', state);
  return redirect(authorize.toString(), { 'set-cookie': stateCookie(state) });
}

/** Run a request against the Clover REST API with Bearer auth. */
export async function cloverApi({ path, method = 'GET', accessToken, body, fetchImpl = fetch }) {
  const headers = {
    authorization: `Bearer ${accessToken}`,
    accept: 'application/json',
  };
  let payload;
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const response = await fetchImpl(`${CLOVER_API_BASE}${path}`, { method, headers, body: payload });
  const text = await response.text().catch(() => '');
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  return { response, data, text };
}

async function handleOauthCallback(request, env, url, fetchImpl) {
  const cookieState = parseCookies(request)[STATE_COOKIE] || '';
  const queryState = url.searchParams.get('state') || '';
  const error = url.searchParams.get('error');

  if (error) {
    return messagePage({
      title: 'Not connected',
      heading: 'Clover authorization was not completed',
      message: `Clover returned: ${error}. You can close this page and start again from the Rewuu Feedback Forms page.`,
      status: 400,
    });
  }
  if (!cookieState || !queryState || !safeEqual(cookieState, queryState)) {
    return messagePage({
      title: 'Invalid state',
      heading: 'This connection link is no longer valid',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  const code = url.searchParams.get('code') || '';
  if (!code) {
    return messagePage({
      title: 'Missing code',
      heading: 'Clover did not return an authorization code',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  if (!env.CLOVER_CLIENT_ID || !env.CLOVER_CLIENT_SECRET) {
    return messagePage({
      title: 'Not configured',
      heading: 'Clover connection is not configured yet',
      message: 'The Clover client credentials are missing. Please try again later.',
      status: 503,
    });
  }

  const form = new URLSearchParams({
    client_id: env.CLOVER_CLIENT_ID,
    client_secret: env.CLOVER_CLIENT_SECRET,
    code,
  });

  let tokenResponse;
  let tokenData;
  try {
    tokenResponse = await fetchImpl(CLOVER_TOKEN_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });
    tokenData = await tokenResponse.json();
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'Clover did not respond',
      message: 'The connection could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  if (!tokenResponse.ok || !tokenData?.access_token) {
    return messagePage({
      title: 'Connection failed',
      heading: 'Clover declined the connection',
      message: 'The authorization could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  const accessToken = String(tokenData.access_token);

  let merchantId = String(tokenData.merchant_id ?? tokenData.merchantId ?? '');
  let merchantName = String(tokenData.merchant_name ?? tokenData.merchantName ?? '');
  try {
    const merchant = await cloverApi({ path: '/merchants/current', accessToken, fetchImpl });
    if (merchant.response.ok && merchant.data && typeof merchant.data === 'object') {
      merchantId = String(merchant.data.id ?? merchantId);
      merchantName = String(merchant.data.name ?? merchantName);
    }
  } catch {
    // The connection can still be stored with the token's merchant id.
  }

  const record = {
    merchant_id: merchantId,
    merchant_name: merchantName,
    access_token: accessToken,
    refresh_token: tokenData.refresh_token ? String(tokenData.refresh_token) : '',
    token_type: tokenData.token_type || 'bearer',
    access_token_expiration: tokenData.access_token_expiration ?? null,
    refresh_token_expiration: tokenData.refresh_token_expiration ?? null,
    connected_at: new Date().toISOString(),
  };
  try {
    const store = getStore(env);
    const payload = JSON.stringify(record);
    await store.put('connection:default', payload);
    if (merchantId && merchantId !== 'default') await store.put(`connection:${merchantId}`, payload);
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'The connection could not be saved',
      message: 'Please try again in a moment.',
      status: 500,
    });
  }

  const response = html(connectedPage({ merchantName, merchantId }), 200);
  response.headers.set('set-cookie', clearStateCookie());
  return response;
}

/**
 * Auth check for the Clover webhook. Fail-closed when no secret is configured.
 *
 * Accepted credentials:
 *   - Clover Auth Code header `X-Clover-Auth` matching CLOVER_WEBHOOK_AUTH_CODE
 *   - `Authorization: Bearer <REWUU_SYNC_SECRET>`
 *   - `X-Rewuu-Signature: sha256=<hex HMAC-SHA256 of the raw body>` (REWUU_SYNC_SECRET)
 */
export async function authenticateCloverWebhook(request, env, bodyText) {
  const authCode = env.CLOVER_WEBHOOK_AUTH_CODE;
  const syncSecret = env.REWUU_SYNC_SECRET;
  if (!authCode && !syncSecret) {
    return { ok: false, status: 503, error: 'Webhook is not configured' };
  }

  if (authCode) {
    const header = request.headers.get('x-clover-auth');
    if (header && safeEqual(header.trim(), authCode)) return { ok: true };
  }

  if (syncSecret) {
    const bearer = (request.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
    if (bearer && safeEqual(bearer[1].trim(), syncSecret)) return { ok: true };

    const signature = request.headers.get('x-rewuu-signature');
    if (signature && (await verifyHmacSignature(syncSecret, bodyText, signature))) return { ok: true };
  }

  return { ok: false, status: 401, error: 'Unauthorized' };
}

function clip(value) {
  if (value === null || value === undefined) return null;
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return text.length > MAX_FIELD_LENGTH ? `${text.slice(0, MAX_FIELD_LENGTH)}...` : text;
}

function isOrderOrPaymentEvent(type) {
  const normalized = String(type || '').toUpperCase();
  return normalized.includes('ORDER') || normalized.includes('PAYMENT');
}

/** Flatten a Clover webhook message into clean order/payment event records. */
export function extractCloverEvents(body) {
  if (!body || typeof body !== 'object') return [];
  const type = String(body.type || '');
  if (type && !isOrderOrPaymentEvent(type)) return [];

  const merchants = body.merchants && typeof body.merchants === 'object' ? body.merchants : {};
  const occurredAt = body.createdTime ? new Date(Number(body.createdTime)).toISOString() : new Date().toISOString();
  const events = [];

  for (const [merchantId, merchant] of Object.entries(merchants)) {
    if (!merchant || typeof merchant !== 'object') continue;
    for (const kind of ['orders', 'payments']) {
      const entries = merchant[kind];
      if (!entries || typeof entries !== 'object') continue;
      for (const [entityId, entity] of Object.entries(entries)) {
        if (events.length >= MAX_EVENTS_PER_REQUEST) return events;
        const data = {};
        if (entity && typeof entity === 'object') {
          if (entity.id) data.id = String(entity.id);
          if (entity.currency) data.currency = clip(entity.currency);
          if (entity.total !== undefined) data.total = entity.total;
          if (entity.amount !== undefined) data.amount = entity.amount;
          if (entity.state) data.state = clip(entity.state);
          if (entity.result) data.result = clip(entity.result);
          if (entity.orderRef) data.order_ref = clip(entity.orderRef);
          if (entity.createdTime) data.created_time = entity.createdTime;
          if (entity.clientCreatedTime) data.client_created_time = entity.clientCreatedTime;
        }
        events.push({
          source: 'clover',
          event_type: `clover.${(type || (kind === 'orders' ? 'ORDER_EVENT' : 'PAYMENT_EVENT')).toLowerCase()}`,
          clover_event_type: type || null,
          entity_type: kind === 'orders' ? 'order' : 'payment',
          entity_id: String(entityId),
          merchant_id: String(merchantId),
          occurred_at: occurredAt,
          data,
        });
      }
    }
  }
  return events;
}

async function handleWebhook(request, env, fetchImpl) {
  let bodyText;
  try {
    bodyText = await request.text();
  } catch {
    return json({ ok: false, error: 'Unreadable request body' }, { status: 400 });
  }

  // Clover sends a one-time verification POST (only a verificationCode field)
  // when an app's webhook URL is saved in the Developer Dashboard. No auth
  // header is attached yet, so this narrow handshake is accepted separately
  // and the code is stored in KV for the developer to paste into Clover.
  let verificationBody = null;
  try {
    verificationBody = JSON.parse(bodyText);
  } catch {
    verificationBody = null;
  }
  if (
    verificationBody &&
    typeof verificationBody === 'object' &&
    typeof verificationBody.verificationCode === 'string' &&
    !verificationBody.type &&
    !verificationBody.merchants
  ) {
    if (env.CLOVER_KV && typeof env.CLOVER_KV.put === 'function') {
      await env.CLOVER_KV.put('clover:verification_code', verificationBody.verificationCode);
    }
    return json({ ok: true, verified: true });
  }

  const auth = await authenticateCloverWebhook(request, env, bodyText);
  if (!auth.ok) return json({ ok: false, error: auth.error }, { status: auth.status });

  let body;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return json({ ok: false, error: 'Invalid JSON body' }, { status: 400 });
  }

  const events = extractCloverEvents(body);
  if (events.length === 0) {
    return json({ ok: true, forwarded: 0, ignored: true });
  }

  if (!env.REWUU_API_KEY) {
    return json({ ok: false, error: 'REWUU_API_KEY is not configured' }, { status: 503 });
  }

  for (const event of events) {
    let response;
    try {
      response = await fetchImpl(REWUU_EVENTS_URL, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${env.REWUU_API_KEY}`,
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify(event),
      });
    } catch {
      return json({ ok: false, error: 'Rewuu did not respond' }, { status: 502 });
    }
    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      return json(
        {
          ok: false,
          error: detail ? `Rewuu rejected the event: ${detail.slice(0, 300)}` : 'Rewuu rejected the event',
          rewuu_status: response.status,
          forwarded: 0,
        },
        { status: 502 },
      );
    }
  }

  return json({ ok: true, forwarded: events.length, events: events.map((event) => `${event.entity_type}:${event.entity_id}`) });
}

export function createWorker({ fetchImpl = fetch } = {}) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const method = request.method.toUpperCase();

      if (method === 'GET' && path === '/health') return handleHealth();
      if (method === 'GET' && path === '/') return landingPage();
      if (method === 'GET' && path === '/privacy') return privacyPage();
      if (method === 'GET' && path === '/terms') return termsPage();
      if (method === 'GET' && path === '/oauth/start') return handleOauthStart(request, env);
      if (method === 'GET' && path === '/oauth/callback') {
        return handleOauthCallback(request, env, url, fetchImpl);
      }
      if (method === 'POST' && path === '/webhooks/clover') return handleWebhook(request, env, fetchImpl);

      return json({ ok: false, error: 'Not found' }, { status: 404 });
    },
  };
}

export default createWorker();
