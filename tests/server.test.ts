import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosServerClient,
  PaymosServerError,
  buildWebhookSignatureHeader,
  createPaymosInvoiceProxyHandler,
  createPaymosWebhookHandler,
} from "../src/paymos/server.js";

const VALID_CRYPTO_BLOCK = {
  enabled: true,
  pricingMode: "crypto" as const,
  amount: "25.00",
  currency: "USDT",
  network: "TRC20" as const,
  customerFeePercent: 0,
  productTitle: "Pro Plan",
};

interface ProblemBody {
  type: string;
  title: string;
  status: number;
  detail: string;
  code: string;
  [key: string]: unknown;
}

async function expectProblemResponse(
  res: Response,
  expectedStatus: number,
  expectedCode: string,
  options?: { expectedTitle?: string; expectedDetail?: string; forbiddenSubstrings?: string[] },
): Promise<ProblemBody> {
  expect(res.status).toBe(expectedStatus);
  expect(res.headers.get("Content-Type")).toBe("application/problem+json; charset=utf-8");
  expect(res.headers.get("Cache-Control")).toBe("no-store");
  expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");

  const rawText = await res.text();
  for (const forbidden of options?.forbiddenSubstrings ?? []) {
    expect(rawText).not.toContain(forbidden);
  }

  const body = JSON.parse(rawText) as ProblemBody;
  expect(Object.keys(body).sort()).toEqual(["code", "detail", "status", "title", "type"]);
  expect("error" in body).toBe(false);
  expect(body.status).toBe(expectedStatus);
  expect(body.code).toBe(expectedCode);
  expect(body.type).toBe(`https://paymos.io/docs/errors/codes#${expectedCode}`);
  expect(typeof body.title).toBe("string");
  expect(body.title.length).toBeGreaterThan(0);
  expect(typeof body.detail).toBe("string");
  expect(body.detail.length).toBeGreaterThan(0);

  if (options?.expectedTitle !== undefined) {
    expect(body.title).toBe(options.expectedTitle);
  }
  if (options?.expectedDetail !== undefined) {
    expect(body.detail).toBe(options.expectedDetail);
  }
  return body;
}

describe("Companion server module (src/paymos/server.ts)", () => {
  it("PaymosServerClient signs POST /v1/invoices with canonical HMAC-SHA256, redirect:'error', and omits network for fiat", async () => {
    let seenUrl = "";
    let seenHeaders: Headers | null = null;
    let seenBody = "";
    let seenRedirect: RequestRedirect | undefined;

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      seenUrl = String(input);
      seenHeaders = new Headers(init?.headers);
      seenBody = typeof init?.body === "string" ? init.body : "";
      seenRedirect = init?.redirect;
      return new Response(
        JSON.stringify({
          invoice_id: "inv_prod_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_prod_1",
          order: { external_id: "order-1", amount: "47.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    };

    const client = new PaymosServerClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    const invoice = await client.createInvoice({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      network: "TRC20", // MUST be omitted on the wire for fiat pricing
      external_order_id: "order-1",
      customer_fee_percent: 100,
    });

    expect(seenUrl).toBe("https://api.paymos.io/v1/invoices");
    expect(seenRedirect).toBe("error");
    expect(seenHeaders!.get(PAYMOS_TIMESTAMP_HEADER)).toBe("1700000000");
    expect(seenHeaders!.get("Authorization")).toMatch(/^HMAC-SHA256 pk_test_key:[A-Za-z0-9+/=]+$/);
    expect(seenHeaders!.get("User-Agent")).toBe(PAYMOS_USER_AGENT);

    const sentJson = JSON.parse(seenBody) as Record<string, unknown>;
    expect(sentJson.network).toBeUndefined();
    expect(sentJson.customer_fee_percent).toBe(100);
    expect(invoice.invoice_id).toBe("inv_prod_1");
  });

  it("PaymosServerClient rejects rk_* payout keys, invalid numeric bounds, bad currencies, wgt_ order IDs, oversized quantities, and 3xx redirects", async () => {
    expect(
      () =>
        new PaymosServerClient({
          apiKey: "rk_live_payout_key",
          apiSecret: "sk_live_secret",
        }),
    ).toThrow(TypeError);

    expect(
      () =>
        new PaymosServerClient({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          baseUrl: "http://127.0.0.1:8080",
        }),
    ).toThrow(TypeError);

    for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, 0, -5, 1.5]) {
      expect(
        () =>
          new PaymosServerClient({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_secret",
            timeoutMs: badNum,
          }),
      ).toThrow(TypeError);
      expect(
        () =>
          new PaymosServerClient({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_secret",
            maxResponseBytes: badNum,
          }),
      ).toThrow(TypeError);
    }

    const redirectFetch: typeof globalThis.fetch = async () =>
      new Response(null, { status: 302, headers: { Location: "https://evil.example.com" } });

    const client = new PaymosServerClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: redirectFetch,
    });

    await expect(client.getTime()).rejects.toMatchObject({
      status: 502,
      code: "redirect_blocked",
    });

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "BTC",
        external_order_id: "ord-1",
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "wgt_123",
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "x".repeat(129),
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-2",
        products: [{ title: "Item", quantity: 2_147_483_648, unit_amount: "1.00" }],
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      client.cancelInvoice("inv_1", 123 as unknown as string),
    ).rejects.toThrow(TypeError);
  });

  it("redacts apiSecret, apiKey, HMAC headers, and bounds error length in PaymosServerClient and proxy error responses", async () => {
    const secret = "sk_live_top_secret_987654";
    const apiKey = "pk_live_public_123456";
    const leakyFetch: typeof globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          code: `err_${apiKey}`,
          detail: `Upstream failed with ${secret} and Authorization: HMAC-SHA256 ${apiKey}:badSig123 and whsec_abc999 ${"Z".repeat(700)}`,
        }),
        { status: 500, headers: { "Content-Type": "application/json" } },
      );

    const client = new PaymosServerClient({
      apiKey,
      apiSecret: secret,
      fetch: leakyFetch,
    });

    try {
      await client.getTime();
      expect.unreachable("Should have thrown PaymosServerError");
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosServerError);
      const serverErr = err as PaymosServerError;
      expect(serverErr.message.length).toBeLessThanOrEqual(500);
      expect(serverErr.message).not.toContain(secret);
      expect(serverErr.message).not.toContain(apiKey);
      expect(serverErr.message).not.toContain("badSig123");
      expect(serverErr.message).not.toContain("whsec_abc999");
    }

    const handler = createPaymosInvoiceProxyHandler({
      apiKey,
      apiSecret: secret,
      projectId: "prj_1",
      authorizeRequest: () => true,
      fetch: leakyFetch,
    });

    const proxyRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(proxyRes, 500, "upstream_error", {
      expectedTitle: "Internal Server Error",
      expectedDetail: "Unable to create Paymos invoice.",
      forbiddenSubstrings: [secret, apiKey, "badSig123", "whsec_abc999", "Upstream failed", "ZZZZ"],
    });
  });

  it("createPaymosInvoiceProxyHandler requires authorizeRequest, validates allowedOrigins strictly, blocks non-allowlisted Origin 403, rejects disabled blocks, and caps external_order_id <= 128", async () => {
    // Missing authorizeRequest MUST throw (never fail open)
    expect(() =>
      createPaymosInvoiceProxyHandler({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        projectId: "prj_1",
      } as unknown as Parameters<typeof createPaymosInvoiceProxyHandler>[0]),
    ).toThrow(TypeError);

    // Invalid allowedOrigins MUST throw
    expect(() =>
      createPaymosInvoiceProxyHandler({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        projectId: "prj_1",
        allowedOrigins: ["*"],
        authorizeRequest: () => true,
      }),
    ).toThrow(TypeError);

    expect(() =>
      createPaymosInvoiceProxyHandler({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        projectId: "prj_1",
        allowedOrigins: ["https://plugins-cdn.datocms.com/"],
        authorizeRequest: () => true,
      }),
    ).toThrow(TypeError);

    expect(() =>
      createPaymosInvoiceProxyHandler({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        projectId: "prj_1",
        maxRequestBytes: Number.NaN,
        authorizeRequest: () => true,
      }),
    ).toThrow(TypeError);

    let capturedExternalOrderId = "";
    const mockFetch = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      const sent = JSON.parse(String(init?.body)) as { external_order_id: string };
      capturedExternalOrderId = sent.external_order_id;
      return new Response(
        JSON.stringify({
          invoice_id: "inv_dato_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_dato_1",
          order: {
            external_id: sent.external_order_id,
            amount: "25.00",
            currency: "USDT",
            network: "TRC20",
          },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    });

    const authSpy = vi.fn((req: Request) => {
      if (req.headers.get("x-throw") === "1") {
        throw new Error("internal auth db crashed with sk_test_super_secret");
      }
      return req.headers.get("x-proxy-token") === "valid-token";
    });

    const handler = createPaymosInvoiceProxyHandler({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_super_secret",
      projectId: "prj_1",
      allowedOrigins: ["https://plugins-cdn.datocms.com"],
      authorizeRequest: authSpy,
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    // Disallowed Origin -> immediate 403 ProblemDetails BEFORE authorizeRequest or Paymos (no CORS header)
    const badOriginRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil.example.com",
          "X-Proxy-Token": "valid-token",
        },
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    expect(badOriginRes.headers.get("Access-Control-Allow-Origin")).toBeNull();
    await expectProblemResponse(badOriginRes, 403, "origin_forbidden", {
      expectedTitle: "Forbidden",
      expectedDetail: "Request origin is not permitted.",
    });
    expect(authSpy).not.toHaveBeenCalled();
    expect(mockFetch).not.toHaveBeenCalled();

    // Throwing authorizeRequest -> safe 403 ProblemDetails with CORS headers and zero secret leakage
    const throwingAuthRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://plugins-cdn.datocms.com",
          "x-throw": "1",
        },
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    expect(throwingAuthRes.headers.get("Access-Control-Allow-Origin")).toBe(
      "https://plugins-cdn.datocms.com",
    );
    await expectProblemResponse(throwingAuthRes, 403, "authorization_error", {
      expectedTitle: "Forbidden",
      expectedDetail: "Proxy authorization check failed.",
      forbiddenSubstrings: ["sk_test_super_secret", "internal auth db crashed"],
    });

    // Disabled payment block -> 400 payment_block_disabled ProblemDetails
    const disabledRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://plugins-cdn.datocms.com",
          "X-Proxy-Token": "valid-token",
        },
        body: JSON.stringify({ block: { ...VALID_CRYPTO_BLOCK, enabled: false } }),
      }),
    );
    expect(disabledRes.headers.get("Access-Control-Allow-Origin")).toBe(
      "https://plugins-cdn.datocms.com",
    );
    await expectProblemResponse(disabledRes, 400, "payment_block_disabled", {
      expectedTitle: "Bad Request",
      expectedDetail: "Payment block is disabled and cannot create an invoice.",
    });

    // Reserved wgt_ explicit externalOrderId -> 400 invalid_external_order_id ProblemDetails
    const wgtRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://plugins-cdn.datocms.com",
          "X-Proxy-Token": "valid-token",
        },
        body: JSON.stringify({ externalOrderId: "wgt_999", block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(wgtRes, 400, "invalid_external_order_id", {
      expectedTitle: "Bad Request",
      expectedDetail: "Invalid external_order_id.",
    });

    // Very long prefix + recordId -> auto-generated external_order_id fits <= 128 chars
    const longOkRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://plugins-cdn.datocms.com",
          "X-Proxy-Token": "valid-token",
        },
        body: JSON.stringify({
          recordId: "r".repeat(120),
          block: { ...VALID_CRYPTO_BLOCK, externalOrderPrefix: "p".repeat(64) },
        }),
      }),
    );
    expect(longOkRes.status).toBe(201);
    expect(capturedExternalOrderId.length).toBeLessThanOrEqual(128);
  });

  it("createPaymosWebhookHandler validates options, enforces strict envelope fields, and swallows stream cancel errors on 413", async () => {
    expect(() =>
      createPaymosWebhookHandler({
        secret: "whsec_test",
        onEvent: "not-a-fn" as unknown as () => void,
      }),
    ).toThrow(TypeError);

    expect(() =>
      createPaymosWebhookHandler({
        secret: "whsec_test",
        maxBodyBytes: 0,
        onEvent: () => {},
      }),
    ).toThrow(TypeError);

    const seenEvents: string[] = [];
    const secret = "whsec_test_secret";
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","is_test":true}}';
    const dualHeader = await buildWebhookSignatureHeader({
      secret: "whsec_other_previous",
      secondarySecret: secret,
      timestamp: 1700000000,
      rawBody,
    });

    const handler = createPaymosWebhookHandler({
      secret,
      nowSeconds: () => 1700000000,
      onEvent: (event) => {
        seenEvents.push(event.event_id);
      },
    });

    const okRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: dualHeader,
        },
        body: rawBody,
      }),
    );
    expect(okRes.status).toBe(200);
    expect(seenEvents).toEqual(["evt_123"]);

    // Malformed envelopes (blank event_id, bad version, negative occurred_at) -> 400
    const badEnvelopes = [
      '{"event_id":"   ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":0,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":-5,"data":{}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":"1","occurred_at":1700000000,"data":{}}',
    ];
    for (const badEnvelope of badEnvelopes) {
      const header = await buildWebhookSignatureHeader({
        secret,
        timestamp: 1700000000,
        rawBody: badEnvelope,
      });
      const res = await handler(
        new Request("https://shop.example.com/api/paymos/webhook", {
          method: "POST",
          headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: header },
          body: badEnvelope,
        }),
      );
      expect(res.status, badEnvelope).toBe(400);
    }

    // Stream cancel rejection on oversized payload must NOT mask 413
    const smallHandler = createPaymosWebhookHandler({
      secret,
      maxBodyBytes: 256,
      nowSeconds: () => 1700000000,
      onEvent: () => {},
    });
    const fakeStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(512).fill(65));
      },
      cancel() {
        return Promise.reject(new Error("cancel failed"));
      },
    });
    const oversizedReq = new Request("https://shop.example.com/api/paymos/webhook", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: dualHeader },
      body: fakeStream,
      duplex: "half",
    } as RequestInit);

    const tooLargeRes = await smallHandler(oversizedReq);
    await expectProblemResponse(tooLargeRes, 413, "payload_too_large", {
      expectedTitle: "Payload Too Large",
      expectedDetail: "Request body exceeds the maximum allowed size.",
      forbiddenSubstrings: ["256", "cancel failed"],
    });
  });

  it("returns RFC 9457 ProblemDetails with static details across all createPaymosInvoiceProxyHandler error paths and never leaks canary exceptions", async () => {
    const CANARY = "CANARY_SECRET_STACK_991122";
    const allowedOrigin = "https://plugins-cdn.datocms.com";

    let upstreamBehavior:
      | "ok"
      | "bad_checkout_url"
      | "rate_limited"
      | "amount_too_small"
      | "idempotency_conflict"
      | "redirect"
      | "network_throw" = "ok";

    const mockFetch: typeof globalThis.fetch = async () => {
      if (upstreamBehavior === "network_throw") {
        throw new Error(`ECONNREFUSED ${CANARY} at /internal/proxy.ts:42`);
      }
      if (upstreamBehavior === "redirect") {
        return new Response(null, { status: 302, headers: { Location: "https://evil.example.com" } });
      }
      if (upstreamBehavior === "rate_limited") {
        return new Response(
          JSON.stringify({ code: "rate_limited", detail: `Rate limited ${CANARY}` }),
          { status: 429, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      if (upstreamBehavior === "amount_too_small") {
        return new Response(
          JSON.stringify({
            code: "invoice_amount_below_minimum",
            detail: `Minimum exceeded with ${CANARY}`,
          }),
          { status: 400, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      if (upstreamBehavior === "idempotency_conflict") {
        return new Response(
          JSON.stringify({ code: "idempotency_conflict", detail: `Conflict ${CANARY}` }),
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return new Response(
        JSON.stringify({
          invoice_id: "inv_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url:
            upstreamBehavior === "bad_checkout_url"
              ? "https://evil.example.com/i/inv_1"
              : "https://pay.paymos.io/i/inv_1",
          order: { external_id: "order-1", amount: "25.00", currency: "USDT", network: "TRC20" },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    };

    const handler = createPaymosInvoiceProxyHandler({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      projectId: "prj_1",
      maxRequestBytes: 512,
      allowedOrigins: [allowedOrigin],
      authorizeRequest: (req) => req.headers.get("x-proxy-token") === "ok",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    const authedHeaders = {
      "Content-Type": "application/json",
      Origin: allowedOrigin,
      "X-Proxy-Token": "ok",
    };

    // 405 Method Not Allowed
    const getRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "GET",
        headers: { Origin: allowedOrigin },
      }),
    );
    expect(getRes.headers.get("Access-Control-Allow-Origin")).toBe(allowedOrigin);
    await expectProblemResponse(getRes, 405, "method_not_allowed", {
      expectedTitle: "Method Not Allowed",
      expectedDetail: "Use POST.",
    });

    // 401 Unauthorized
    const unauthRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: allowedOrigin },
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    expect(unauthRes.headers.get("Access-Control-Allow-Origin")).toBe(allowedOrigin);
    await expectProblemResponse(unauthRes, 401, "unauthorized", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Proxy request is not authorized.",
    });

    // 413 Payload Too Large (must NOT leak internal byte limit or error.message)
    const oversizedRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK, pad: "x".repeat(1024) }),
      }),
    );
    expect(oversizedRes.headers.get("Access-Control-Allow-Origin")).toBe(allowedOrigin);
    await expectProblemResponse(oversizedRes, 413, "payload_too_large", {
      expectedTitle: "Payload Too Large",
      expectedDetail: "Request body exceeds the maximum allowed size.",
      forbiddenSubstrings: ["512"],
    });

    // 400 Invalid JSON
    const badJsonRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: "{not-json",
      }),
    );
    await expectProblemResponse(badJsonRes, 400, "invalid_json", {
      expectedTitle: "Bad Request",
      expectedDetail: "Request body must be valid UTF-8 JSON.",
    });

    // 400 Non-object JSON payload
    const arrayBodyRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: "[]",
      }),
    );
    await expectProblemResponse(arrayBodyRes, 400, "invalid_payload", {
      expectedTitle: "Bad Request",
      expectedDetail: "Request body must be a JSON object.",
    });

    // 400 Validation failed (does not echo arbitrary untrusted input or error envelope)
    const badBlockRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({
          block: { ...VALID_CRYPTO_BLOCK, network: CANARY },
        }),
      }),
    );
    await expectProblemResponse(badBlockRes, 400, "validation_failed", {
      expectedTitle: "Bad Request",
      expectedDetail: "Invalid Paymos payment block configuration.",
      forbiddenSubstrings: [CANARY],
    });

    // 400 Throwing clock during external_order_id generation never leaks clock exception message
    const throwingClockHandler = createPaymosInvoiceProxyHandler({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      projectId: "prj_1",
      authorizeRequest: () => true,
      fetch: mockFetch,
      clock: () => {
        throw new Error(`clock exploded ${CANARY}`);
      },
    });
    const clockErrRes = await throwingClockHandler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(clockErrRes, 400, "invalid_external_order_id", {
      expectedTitle: "Bad Request",
      expectedDetail: "Invalid external_order_id.",
      forbiddenSubstrings: [CANARY, "clock exploded"],
    });

    // 502 Unexpected checkout URL from upstream
    upstreamBehavior = "bad_checkout_url";
    const badCheckoutRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(badCheckoutRes, 502, "invalid_checkout_url", {
      expectedTitle: "Bad Gateway",
      expectedDetail: "Upstream returned an unexpected checkout URL.",
    });

    // 429 Allowlisted upstream code uses static detail (never raw upstream detail)
    upstreamBehavior = "rate_limited";
    const rateLimitedRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(rateLimitedRes, 429, "rate_limited", {
      expectedTitle: "Too Many Requests",
      forbiddenSubstrings: [CANARY],
    });

    // 400 Allowlisted invoice_amount_below_minimum uses static detail
    upstreamBehavior = "amount_too_small";
    const minRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(minRes, 400, "invoice_amount_below_minimum", {
      expectedTitle: "Bad Request",
      forbiddenSubstrings: [CANARY],
    });

    // 409 Allowlisted idempotency_conflict uses static detail
    upstreamBehavior = "idempotency_conflict";
    const conflictRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(conflictRes, 409, "idempotency_conflict", {
      expectedTitle: "Conflict",
      forbiddenSubstrings: [CANARY],
    });

    // 502 Redirect blocked from upstream
    upstreamBehavior = "redirect";
    const redirectRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(redirectRes, 502, "redirect_blocked", {
      expectedTitle: "Bad Gateway",
    });

    // 502 Unexpected network throw never leaks canary message or stack
    upstreamBehavior = "network_throw";
    const networkErrRes = await handler(
      new Request("https://shop.example.com/api/paymos/checkout", {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ block: VALID_CRYPTO_BLOCK }),
      }),
    );
    await expectProblemResponse(networkErrRes, 502, "upstream_error", {
      expectedTitle: "Bad Gateway",
      expectedDetail: "Unable to create Paymos invoice.",
      forbiddenSubstrings: [CANARY, "ECONNREFUSED", "/internal/proxy.ts"],
    });
  });

  it("returns RFC 9457 ProblemDetails across all createPaymosWebhookHandler error paths and masks internal config/clock/onEvent failures", async () => {
    const CANARY = "CANARY_WEBHOOK_SECRET_7744";
    const secret = "whsec_test_secret";
    const validBody =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}';
    const validHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody: validBody,
    });

    const handler = createPaymosWebhookHandler({
      secret,
      toleranceSeconds: 300,
      nowSeconds: () => 1700000000,
      onEvent: () => {},
    });

    // 405 Method Not Allowed
    const getRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", { method: "GET" }),
    );
    await expectProblemResponse(getRes, 405, "method_not_allowed", {
      expectedTitle: "Method Not Allowed",
      expectedDetail: "Use POST.",
    });

    // 400 Read error from broken stream never leaks canary error.message
    const brokenStream = new ReadableStream<Uint8Array>({
      pull() {
        return Promise.reject(new Error(`stream read blew up ${CANARY}`));
      },
    });
    const readErrRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        body: brokenStream,
        duplex: "half",
      } as RequestInit),
    );
    await expectProblemResponse(readErrRes, 400, "read_error", {
      expectedTitle: "Bad Request",
      expectedDetail: "Failed to read webhook body.",
      forbiddenSubstrings: [CANARY, "stream read blew up"],
    });

    // 401 Malformed header returns uniform invalid_signature (no secret-presence oracle)
    const malformedSigRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: "not-a-valid-header" },
        body: validBody,
      }),
    );
    await expectProblemResponse(malformedSigRes, 401, "invalid_signature", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Webhook signature verification failed.",
    });

    // 401 Timestamp skew returns uniform invalid_signature (does NOT leak toleranceSeconds or skewSeconds)
    const staleHandler = createPaymosWebhookHandler({
      secret,
      toleranceSeconds: 300,
      nowSeconds: () => 1700000999,
      onEvent: () => {},
    });
    const skewRes = await staleHandler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody,
      }),
    );
    await expectProblemResponse(skewRes, 401, "invalid_signature", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Webhook signature verification failed.",
      forbiddenSubstrings: ["999", "300", "timestamp_skew"],
    });

    // 401 Signature mismatch
    const badSigRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody.replace("inv_1", "inv_tampered"),
      }),
    );
    await expectProblemResponse(badSigRes, 401, "invalid_signature", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Webhook signature verification failed.",
    });

    // Anti-oracle invariant: unauthenticated requests MUST produce byte-for-byte identical 401 responses
    // regardless of whether webhook secret is configured or empty.
    const emptySecretHandler = createPaymosWebhookHandler({
      secret: "   ",
      nowSeconds: () => 1700000000,
      onEvent: () => {},
    });
    const oracleProbes: Array<{ name: string; headers: Record<string, string>; body: string }> = [
      { name: "missing header", headers: {}, body: validBody },
      {
        name: "malformed header",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: "malformed" },
        body: validBody,
      },
      {
        name: "stale timestamp",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader.replace("1700000000", "1600000000") },
        body: validBody,
      },
      {
        name: "wrong signature",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody.replace("inv_1", "inv_wrong"),
      },
    ];
    for (const probe of oracleProbes) {
      const configuredRes = await handler(
        new Request("https://shop.example.com/api/paymos/webhook", {
          method: "POST",
          headers: probe.headers,
          body: probe.body,
        }),
      );
      const unconfiguredRes = await emptySecretHandler(
        new Request("https://shop.example.com/api/paymos/webhook", {
          method: "POST",
          headers: probe.headers,
          body: probe.body,
        }),
      );
      expect(configuredRes.status, probe.name).toBe(401);
      expect(unconfiguredRes.status, probe.name).toBe(401);
      expect(unconfiguredRes.headers.get("Content-Type"), probe.name).toBe(
        configuredRes.headers.get("Content-Type"),
      );
      const configuredText = await configuredRes.text();
      const unconfiguredText = await unconfiguredRes.text();
      expect(unconfiguredText, probe.name).toBe(configuredText);
      expect(unconfiguredText, probe.name).not.toContain("empty_secret");
      expect(unconfiguredText, probe.name).not.toContain("signing secret is required");
    }

    // 401 Invalid clock return value (NaN) MUST be masked to generic invalid_signature
    const nanClockHandler = createPaymosWebhookHandler({
      secret,
      nowSeconds: () => Number.NaN,
      onEvent: () => {},
    });
    const nanClockRes = await nanClockHandler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody,
      }),
    );
    await expectProblemResponse(nanClockRes, 401, "invalid_signature", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Webhook signature verification failed.",
      forbiddenSubstrings: ["invalid_timestamp", "Reference Unix timestamp"],
    });

    // 401 Throwing clock MUST be masked and never leak canary
    const throwingClockHandler = createPaymosWebhookHandler({
      secret,
      nowSeconds: () => {
        throw new Error(`Clock crashed ${CANARY}`);
      },
      onEvent: () => {},
    });
    const throwingClockRes = await throwingClockHandler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody,
      }),
    );
    await expectProblemResponse(throwingClockRes, 401, "invalid_signature", {
      expectedTitle: "Unauthorized",
      expectedDetail: "Webhook signature verification failed.",
      forbiddenSubstrings: [CANARY, "Clock", "invalid_timestamp"],
    });

    // 400 Invalid UTF-8 bytes (signed cleanly so verification passes)
    const badUtf8Bytes = new Uint8Array([0xff, 0xfe, 0xfd]);
    const badUtf8Header = await buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody: badUtf8Bytes,
    });
    const badUtf8Res = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: badUtf8Header },
        body: badUtf8Bytes,
      }),
    );
    await expectProblemResponse(badUtf8Res, 400, "invalid_utf8", {
      expectedTitle: "Bad Request",
      expectedDetail: "Webhook payload is not valid UTF-8.",
    });

    // 400 Invalid JSON
    const badJsonBody = "{broken-json";
    const badJsonHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody: badJsonBody,
    });
    const badJsonRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: badJsonHeader },
        body: badJsonBody,
      }),
    );
    await expectProblemResponse(badJsonRes, 400, "invalid_json", {
      expectedTitle: "Bad Request",
      expectedDetail: "Webhook payload is not valid JSON.",
    });

    // 400 Non-object JSON payload
    const arrayBody = "[1,2,3]";
    const arrayHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: 1700000000,
      rawBody: arrayBody,
    });
    const arrayRes = await handler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: arrayHeader },
        body: arrayBody,
      }),
    );
    await expectProblemResponse(arrayRes, 400, "invalid_payload", {
      expectedTitle: "Bad Request",
      expectedDetail: "Webhook payload must be a JSON object.",
    });

    // 500 Throwing onEvent MUST return ProblemDetails without leaking internal exception / canary
    const throwingOnEventHandler = createPaymosWebhookHandler({
      secret,
      nowSeconds: () => 1700000000,
      onEvent: () => {
        throw new Error(`DB error ${CANARY} password=hunter2`);
      },
    });
    const onEventErrRes = await throwingOnEventHandler(
      new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validHeader },
        body: validBody,
      }),
    );
    await expectProblemResponse(onEventErrRes, 500, "webhook_handler_error", {
      expectedTitle: "Internal Server Error",
      expectedDetail: "Webhook event processing failed.",
      forbiddenSubstrings: [CANARY, "DB error", "hunter2"],
    });
  });

  it("R10-A4-10 & R10-A4-07: rejects dot-segment invoiceIds and enforces whsec_*/apiKey/expectedEnvironment + strict boolean data.is_test parity", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("{}", { status: 200 }));
    const client = new PaymosServerClient({
      apiKey: "pk_live_123456",
      apiSecret: "sk_live_secret",
      fetch: fetchSpy,
    });

    for (const badId of [".", "..", " . ", " .. ", "inv 1", "inv\n1"]) {
      await expect(client.getInvoice(badId)).rejects.toThrow(TypeError);
      await expect(client.cancelInvoice(badId, "customer requested")).rejects.toThrow(TypeError);
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    expect(() =>
      createPaymosWebhookHandler({
        secret: "whsec_live_1",
        expectedEnvironment: "staging" as unknown as "production",
        onEvent: () => {},
      }),
    ).toThrow(TypeError);

    const makeReq = async (secret: string, data: Record<string, unknown>, eventId = "evt_env") => {
      const body = JSON.stringify({
        event_id: eventId,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data,
      });
      const header = await buildWebhookSignatureHeader({
        secret,
        timestamp: 1700000000,
        rawBody: body,
      });
      return new Request("https://shop.example.com/api/paymos/webhook", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: header,
        },
        body,
      });
    };

    // 1. whsec_live_* enforces strict boolean is_test === false
    const liveOnEvent = vi.fn();
    const liveHandler = createPaymosWebhookHandler({
      secret: "whsec_live_prod",
      nowSeconds: () => 1700000000,
      onEvent: liveOnEvent,
    });

    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: null },
      { invoice_id: "inv_4", is_test: "false" },
      { invoice_id: "inv_5", is_test: 0 },
      { invoice_id: "inv_6", is_test: 1 },
    ]) {
      const res = await liveHandler(await makeReq("whsec_live_prod", badData));
      await expectProblemResponse(res, 403, "environment_mismatch", {
        expectedTitle: "Forbidden",
      });
    }
    expect(liveOnEvent).not.toHaveBeenCalled();

    const liveOk = await liveHandler(
      await makeReq("whsec_live_prod", { invoice_id: "inv_ok", is_test: false }),
    );
    expect(liveOk.status).toBe(200);
    expect(liveOnEvent).toHaveBeenCalledTimes(1);

    // 2. Unprefixed secret + apiKey / expectedEnvironment enforces strict boolean parity
    const keyedOnEvent = vi.fn();
    const keyedHandler = createPaymosWebhookHandler({
      secret: "whsec_generic_custom",
      apiKey: "pk_live_abc",
      nowSeconds: () => 1700000000,
      onEvent: keyedOnEvent,
    });
    const keyedMismatch = await keyedHandler(
      await makeReq("whsec_generic_custom", { invoice_id: "inv_1", is_test: true }),
    );
    await expectProblemResponse(keyedMismatch, 403, "environment_mismatch", {
      expectedTitle: "Forbidden",
    });
    expect(keyedOnEvent).not.toHaveBeenCalled();

    const keyedOk = await keyedHandler(
      await makeReq("whsec_generic_custom", { invoice_id: "inv_1", is_test: false }),
    );
    expect(keyedOk.status).toBe(200);
    expect(keyedOnEvent).toHaveBeenCalledTimes(1);

    // 3. Conflicting apiKey (pk_live_*) vs secret (whsec_test_*) fails closed 403 for both true & false
    const conflictOnEvent = vi.fn();
    const conflictHandler = createPaymosWebhookHandler({
      secret: "whsec_test_conflict",
      apiKey: "pk_live_conflict",
      nowSeconds: () => 1700000000,
      onEvent: conflictOnEvent,
    });
    for (const flag of [true, false]) {
      const res = await conflictHandler(
        await makeReq("whsec_test_conflict", { invoice_id: "inv_c", is_test: flag }),
      );
      await expectProblemResponse(res, 403, "environment_mismatch", {
        expectedTitle: "Forbidden",
      });
    }
    expect(conflictOnEvent).not.toHaveBeenCalled();

    // 4. Conflicting expectedEnvironment ("production") vs secret ("whsec_test_*") fails closed 403
    const envConflictHandler = createPaymosWebhookHandler({
      secret: "whsec_test_conflict2",
      expectedEnvironment: "production",
      nowSeconds: () => 1700000000,
      onEvent: conflictOnEvent,
    });
    const envConflictRes = await envConflictHandler(
      await makeReq("whsec_test_conflict2", { invoice_id: "inv_c2", is_test: true }),
    );
    await expectProblemResponse(envConflictRes, 403, "environment_mismatch", {
      expectedTitle: "Forbidden",
    });
    expect(conflictOnEvent).not.toHaveBeenCalled();

    // 5. Generic unprefixed secret without apiKey/expectedEnvironment remains backwards compatible
    const legacyOnEvent = vi.fn();
    const legacyHandler = createPaymosWebhookHandler({
      secret: "whsec_generic_legacy",
      nowSeconds: () => 1700000000,
      onEvent: legacyOnEvent,
    });
    const legacyOk = await legacyHandler(
      await makeReq("whsec_generic_legacy", { invoice_id: "inv_legacy" }),
    );
    expect(legacyOk.status).toBe(200);
    expect(legacyOnEvent).toHaveBeenCalledTimes(1);
  });
});
