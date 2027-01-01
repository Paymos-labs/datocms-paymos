# Changelog

All notable changes to `datocms-plugin-paymos` are documented in this file.

## [Unreleased]

## [1.0.5] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.4] - 2026-12-31

- fix(ecosystem): fix remaining 4 Tier-2 CI failures (better-auth, datocms, frappe, raycast)

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-09

### Security & Changed
- **RFC 9457 ProblemDetails HTTP errors (`datocms-plugin-paymos/server`)**: Converted every HTTP error response from `createPaymosInvoiceProxyHandler` and `createPaymosWebhookHandler` to canonical RFC 9457 `ProblemDetails` (`Content-Type: application/problem+json; charset=utf-8`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`) with `{ type, title, status, detail, code }` linking to `https://paymos.io/docs/errors/codes#<code>`.
- **Zero internal exception or config leaks**: Eliminated all runtime `error.message` and `verification.message` propagation into HTTP responses, mapped upstream API errors through a static allowlist/status map, returned uniform `401 invalid_signature` for all webhook signature/configuration/clock verification failures (eliminating secret-presence oracles), and caught throwing `onEvent` handlers cleanly as `500 webhook_handler_error`.
- **DatoCMS UI proxy client (`proxyClient.ts`)**: Added RFC 9457 ProblemDetails parsing (`detail`, `title`, and `code`, with `Accept: application/json, application/problem+json`) plus graceful fallback for custom merchant proxies using legacy JSON error shapes.
- Updated `PAYMOS_USER_AGENT` to `paymos-datocms/1.0.1`.

## [1.0.0] - 2026-12-08

### Added
- DatoCMS Marketplace plugin bundle (`dist/index.html` with relative `./` base) and visuals (`docs/cover.png`, `docs/preview.png`).
- **Config Screen (`renderConfigScreen`)**: Configure Paymos environment (`sandbox` / `production`), strict HTTPS backend checkout proxy URL (never storing raw Paymos API or webhook secrets in DatoCMS parameters), default currency (`USDT`, `USDC`, `USD1`, `DAI`, gold-backed `XAUT`, or fiat currencies like `USD`/`EUR`), default deposit network, and optional webhook endpoint display URL.
- **Manual JSON Field Extension (`paymos_payment_widget`)**: Configure per-record Paymos payment checkout blocks (pricing mode fiat/crypto, positive decimal amount, allowlisted assets and 13 mainnet deposit networks with deposit-only indicator for `NEAR` and `SUI`, 0–100% processing fee pass-through, product title, description, order prefix, and environment override).
- **Item Form Sidebar Panel (`paymos_payment_sidebar`)**: Inspect payment blocks attached to the active CMS record and trigger live or sandbox checkout invoice creation through the merchant's HTTPS signing proxy with explicit timeout, bounded response size, and pinned `pay.paymos.io` / `checkout.paymos.io` link validation.
- **Companion Server & Protocol Modules (`datocms-plugin-paymos/server`, `datocms-plugin-paymos/protocol`)**: Zero-dependency Web Crypto HMAC-SHA256 request signing (`signRequest`), fail-closed dual-`v1` webhook verification (`verifyWebhookSignature`), strict anti-SSRF `validateProxyUrl`, `PaymosServerClient`, `createPaymosInvoiceProxyHandler`, and `createPaymosWebhookHandler`.
