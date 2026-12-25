# Rewuu Feedback Forms for Clover

AI customer feedback software for Clover. Connect your Clover merchant account with OAuth 2.0 so completed orders can trigger a Rewuu Feedback Forms link.

This repository is a small, zero-dependency Cloudflare Worker that implements the public Clover OAuth 2.0 connection and the webhook receiver used by Rewuu Feedback Forms.

## What it does

1. A merchant connects their Clover account through OAuth 2.0.
2. The Worker stores the connection and keeps the merchant's access and refresh tokens in KV.
3. When Clover sends an order or payment webhook, the Worker verifies it, flattens the event and forwards it to Rewuu Feedback Forms at `https://rewuu.com/api/rest/v1/events`.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Returns `{ "ok": true, "service": "rewuu-clover-app" }`. |
| `GET` | `/` | Landing and install page with a Connect to Clover button. |
| `GET` | `/privacy` | Short privacy notice linking to the full policy. |
| `GET` | `/terms` | Short terms notice linking to the full terms. |
| `GET` | `/oauth/start` | Sets a short-lived CSRF `state` cookie and redirects to Clover's authorize URL with `response_type=code`. |
| `GET` | `/oauth/callback` | Verifies `state`, exchanges the code at Clover's token endpoint using client credentials from Worker secrets, reads the merchant, stores the connection and shows a confirmation page. |
| `POST` | `/webhooks/clover` | Verified Clover webhook receiver that forwards order and payment events to Rewuu Feedback Forms. |

## Configuration

Configuration lives in `wrangler.toml` and in Worker secrets. No credentials are stored in this repository.

Required secrets:

| Secret | Purpose |
| --- | --- |
| `CLOVER_CLIENT_ID` | OAuth 2.0 client ID from the Clover developer dashboard. |
| `CLOVER_CLIENT_SECRET` | OAuth 2.0 client secret from the Clover developer dashboard. |
| `CLOVER_WEBHOOK_AUTH_CODE` | Clover Auth Code shown in the app's Webhooks settings. |
| `REWUU_SYNC_SECRET` | Shared secret for the Rewuu sync webhook (Bearer or HMAC-SHA256). |
| `REWUU_API_KEY` | API key for `https://rewuu.com/api/rest/v1/events`. |

Optional plain variables:

| Variable | Purpose |
| --- | --- |
| `REDIRECT_URI` | The HTTPS callback URL registered with Clover. Defaults to `<worker-origin>/oauth/callback`. |

Set secrets with:

```sh
npx wrangler secret put CLOVER_CLIENT_ID
npx wrangler secret put CLOVER_CLIENT_SECRET
npx wrangler secret put CLOVER_WEBHOOK_AUTH_CODE
npx wrangler secret put REWUU_SYNC_SECRET
npx wrangler secret put REWUU_API_KEY
```

`POST /webhooks/clover` is fail-closed. It authenticates with the `X-Clover-Auth` header matching `CLOVER_WEBHOOK_AUTH_CODE`, or with `Authorization: Bearer <REWUU_SYNC_SECRET>`, or with an `X-Rewuu-Signature: sha256=<hex HMAC-SHA256 of the raw request body>` header. If neither secret is configured, the endpoint rejects every request.

## Webhook event format

Clover sends webhook messages shaped like:

```json
{
  "appId": "APP123",
  "type": "ORDER_CREATED",
  "createdTime": 1766000000000,
  "merchants": {
    "M123": {
      "orders": {
        "ORD1": { "id": "ORD1", "currency": "USD", "total": 2500, "state": "OPEN" }
      }
    }
  }
}
```

The Worker forwards one event per order or payment to Rewuu Feedback Forms:

```json
{
  "source": "clover",
  "event_type": "clover.order_created",
  "clover_event_type": "ORDER_CREATED",
  "entity_type": "order",
  "entity_id": "ORD1",
  "merchant_id": "M123",
  "occurred_at": "2025-12-17T00:00:00.000Z",
  "data": { "id": "ORD1", "currency": "USD", "total": 2500, "state": "OPEN" }
}
```

Events that are not order or payment events are acknowledged and ignored.

## Development

Requires Node 20 or newer.

```sh
npm test
npm run scan:wording
npx wrangler dev
npx wrangler deploy
```

## Links

- [Rewuu](https://rewuu.com)
- [Privacy](https://rewuu.com/privacy)
- [Terms](https://rewuu.com/terms)

## License

MIT — see [LICENSE](LICENSE).
