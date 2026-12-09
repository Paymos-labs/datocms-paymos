# Paymos Crypto Payments for DatoCMS (`datocms-plugin-paymos`)

Official **[Paymos](https://paymos.io)** custodial crypto payment gateway plugin for **DatoCMS**. Configure stablecoin and gold-backed crypto payment blocks directly on DatoCMS records, preview hosted checkouts through your own HTTPS signing proxy, and verify Paymos webhooks with a zero-dependency Web Crypto companion server module.

## About Paymos

[Paymos](https://paymos.io) is a **custodial crypto payment processor** designed for digital commerce and SaaS teams:

- **5 supported crypto assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) — see [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`.
- **11 mainnet withdrawal networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA` (`NEAR` and `SUI` are deposit-only).
- **Unified merchant balance per asset:** Incoming deposits across networks credit a unified balance per asset, kept separately in the Paymos double-entry ledger, with no rolling reserves and no forced conversion.
- **Transparent pricing:** Standard **1.0%** incoming processing fee (with optional `0–100%` pass-through to the payer; high-volume merchants may qualify for **0.3%** on request) and **0%** Paymos withdrawal commission (a subsidised network fee applies). See [Paymos Pricing](https://paymos.io/pricing).
- **Single API origin:** `https://api.paymos.io` serves both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).

### Documentation & Video Walkthroughs

- **Website:** [paymos.io](https://paymos.io)
- **Developer Overview:** [paymos.io/docs/overview](https://paymos.io/docs/overview)
- **Webhooks & Signature Verification:** [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- **Supported Currencies & Networks:** [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- **Pricing:** [paymos.io/pricing](https://paymos.io/pricing)
- **Video Walkthroughs (`@paymos_io`):**
  - [Paymos Product & Integration Walkthrough](https://www.youtube.com/watch?v=SU3B0VGn7ng)
  - [Paymos Merchant Setup & API Overview](https://www.youtube.com/watch?v=aHQfHszuRBo)
  - [Crypto Refunds, Overpayments & Underpayments Handled Cleanly](https://www.youtube.com/watch?v=_zjv4i6DSo8)

---

## Security Architecture — Why API Secrets Stay Server-Side

DatoCMS plugin global parameters are delivered to every authenticated editor's browser inside the plugin iframe. Therefore, **`datocms-plugin-paymos` NEVER stores raw Paymos `api_secret`, payout keys (`rk_*`), or webhook secrets (`whsec_*`) in DatoCMS plugin parameters** — and actively rejects them if entered.

Instead, the integration splits responsibilities cleanly:

1. **In DatoCMS (browser iframe):** Editors configure payment blocks (`amount`, `currency`, `pricingMode`, `network`, `customerFeePercent`, product metadata) and click **Create checkout invoice** to call **your HTTPS backend proxy URL**.
2. **On your server or edge runtime (`datocms-plugin-paymos/server`):** Your backend holds `PAYMOS_API_KEY` (`pk_test_*` or `pk_live_*`), `PAYMOS_API_SECRET`, `PAYMOS_PROJECT_ID`, and `PAYMOS_WEBHOOK_SECRET` in server environment variables, signs every `https://api.paymos.io/v1/*` request using canonical HMAC-SHA256, and verifies incoming Paymos webhooks using constant-time dual-`v1` signature verification.

All outbound browser requests from the plugin enforce strict public `https://` validation (blocking plain `http://`, embedded credentials, loopback, and private/metadata IP ranges), explicit `AbortController` timeouts, a 64 KiB bounded response limit, and pinned `https://pay.paymos.io` / `https://checkout.paymos.io` checkout URLs.

---

## What This Plugin Adds to DatoCMS

1. **Global Configuration Screen (`renderConfigScreen`)**
   - Choose active environment (`sandbox` or `production`)
   - Configure your public `https://` backend checkout proxy URL
   - Pick default currency (fiat such as `USD`/`EUR`, stablecoins `USDT`/`USDC`/`USD1`/`DAI`, or gold-backed `XAUT`) and optional default deposit network (with clear deposit-only indicator for `NEAR` and `SUI`)
   - Optionally display your server's webhook URL and a friendly project label
2. **Manual JSON Field Extension (`paymos_payment_widget`)**
   - Attach to any **JSON** field on your Product, Plan, or Checkout models
   - Configure fiat-priced or crypto-priced checkout blocks, strictly validated decimal amounts, network overrides (with automatic `network` omission on fiat invoices and deposit-only notice for `NEAR`/`SUI`), `0–100%` fee pass-through, product title, description, order ID prefix, and sandbox/live badges
   - Trigger live or sandbox hosted checkout preview directly from the editor
3. **Item Form Sidebar Panel (`paymos_payment_sidebar`)**
   - Automatically detects Paymos payment blocks on the active record (including localized JSON fields)
   - Displays a concise summary and creates hosted Paymos checkout links via your HTTPS proxy

---

## Setup Guide

### 1. Install the Plugin in DatoCMS

Install **Paymos Crypto Payments** (`datocms-plugin-paymos`) from the **DatoCMS Marketplace** (Settings → Plugins → Add new → Browse Marketplace).

To use the companion server signing & webhook module in your web app or edge worker, install the package in your backend repository:

```bash
npm install datocms-plugin-paymos
```

### 2. Deploy the Server-Side Signing Proxy & Webhook Handler

The `datocms-plugin-paymos/server` entrypoint uses only Web Standards (`crypto.subtle`, `TextEncoder`, `fetch`, `Request`, `Response`) with zero runtime dependencies — ready for Next.js App Router, Cloudflare Workers, Remix, Astro, Deno, Bun, or Node.js 20+.

All HTTP error responses from `createPaymosInvoiceProxyHandler` and `createPaymosWebhookHandler` follow Paymos's canonical **RFC 9457 ProblemDetails** format (`Content-Type: application/problem+json; charset=utf-8`) with `{ type, title, status, detail, code }` referencing [Paymos Error Codes](https://paymos.io/docs/errors/codes) and static safe messages that never expose internal exceptions or server configuration state.

#### Checkout Proxy Endpoint (Example: Next.js App Router `app/api/paymos/checkout/route.ts`)

`authorizeRequest` is **required** — `createPaymosInvoiceProxyHandler` refuses to start without an explicit authentication gate. Verify a real server-side proxy token, signed session cookie, or verified DatoCMS current-user token (never rely on the `Origin` header alone, since non-browser HTTP clients can spoof `Origin`):

```ts
import { constantTimeEqual, createPaymosInvoiceProxyHandler } from "datocms-plugin-paymos/server";

const encoder = new TextEncoder();

const handler = createPaymosInvoiceProxyHandler({
  apiKey: process.env.PAYMOS_API_KEY!,         // pk_test_* or pk_live_* (rk_* payout keys are rejected)
  apiSecret: process.env.PAYMOS_API_SECRET!,   // strictly server-side
  projectId: process.env.PAYMOS_PROJECT_ID!,   // prj_*
  allowedOrigins: ["https://plugins-cdn.datocms.com"],
  authorizeRequest: async (req) => {
    // Verify a signed session cookie or dedicated proxy token (or validate a DatoCMS current-user token via CMA)
    const expected = process.env.CMS_PROXY_TOKEN ?? "";
    const provided = req.headers.get("x-proxy-token")?.trim() ?? "";
    if (!expected || !provided) return false;
    return constantTimeEqual(encoder.encode(provided), encoder.encode(expected));
  },
});

export const POST = handler;
export const OPTIONS = handler;
```

#### Webhook Verification Endpoint (Example: `app/api/paymos/webhook/route.ts`)

```ts
import { createPaymosWebhookHandler } from "datocms-plugin-paymos/server";

export const POST = createPaymosWebhookHandler({
  secret: process.env.PAYMOS_WEBHOOK_SECRET!, // whsec_*
  toleranceSeconds: 300,
  async onEvent(event) {
    if (event.event_type === "invoice.paid" || event.event_type === "invoice.paid_over") {
      // Fulfill order idempotently using event.event_id
      console.info("Paymos invoice settled:", event.data.invoice_id);
    }
  },
});
```

### 3. Configure the Plugin in DatoCMS

1. Open **Settings → Plugins → Paymos Crypto Payments** in DatoCMS.
2. Select **Sandbox** (with `pk_test_*` on your server proxy) or **Production** (with `pk_live_*`).
3. Enter your **Backend Checkout Proxy URL** (for example `https://shop.example.com/api/paymos/checkout`).
4. Pick your default currency and optional default deposit network, then click **Save Paymos settings**.
5. Open a model in **Schema**, add a **JSON** field (e.g. `paymos_payment`), go to its **Presentation** tab, and choose **Paymos Payment Widget** as the field editor.

---

## Canonical Paymos Wire Protocol (`datocms-plugin-paymos/protocol`)

The companion protocol module implements and pins every vector from the Paymos SDK conformance specification:

- **Request signing (`signRequest`):**
  - Headers: `Authorization: HMAC-SHA256 {api_key}:{base64(HMAC-SHA256(api_secret, stringToSign))}` and `X-Request-Timestamp: {unix_seconds}`
  - `stringToSign = "{ts}\n{UPPER_METHOD}\n{path}\n{query_with_optional_?_prefix}\n{sha256_hex_or_empty}"`
  - Empty request bodies hash to `""` (never `sha256("")`), including empty-body `POST` requests.
- **Webhook verification (`verifyWebhookSignature`):**
  - Header: `X-Webhook-Signature: t={unix},v1={64-hex}[,v1={64-hex}]`
  - Verifies exact raw request bytes (`{timestamp}.{rawBody}`) with constant-time XOR byte comparison, dual-`v1` secret rotation support, and a bounded replay window (`300s` default, configurable `0..86400s`).
  - Fails closed on missing/empty secrets, duplicate or non-integer `t=`, malformed `v1=` segments, timestamp skew, or body tampering.

---

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

MIT — Copyright (c) 2026 [Paymos Labs](https://paymos.io) (`support@paymos.io`).
