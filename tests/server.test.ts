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
    expect(proxyRes.status).toBe(500);
    const bodyText = await proxyRes.text();
    expect(bodyText).not.toContain(secret);
    expect(bodyText).not.toContain(apiKey);
    expect(bodyText).not.toContain("badSig123");
    expect(bodyText).not.toContain("whsec_abc999");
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

    // Disallowed Origin -> immediate 403 BEFORE authorizeRequest or Paymos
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
    expect(badOriginRes.status).toBe(403);
    expect(authSpy).not.toHaveBeenCalled();
    expect(mockFetch).not.toHaveBeenCalled();

    // Throwing authorizeRequest -> safe 403 with CORS headers and zero secret leakage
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
    expect(throwingAuthRes.status).toBe(403);
    expect(throwingAuthRes.headers.get("Access-Control-Allow-Origin")).toBe(
      "https://plugins-cdn.datocms.com",
    );
    expect(await throwingAuthRes.text()).not.toContain("sk_test_super_secret");

    // Disabled payment block -> 400 payment_block_disabled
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
    expect(disabledRes.status).toBe(400);
    expect(await disabledRes.json()).toMatchObject({
      error: { code: "payment_block_disabled" },
    });

    // Reserved wgt_ explicit externalOrderId -> 400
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
    expect(wgtRes.status).toBe(400);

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
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const dualHeader =
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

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
    expect(tooLargeRes.status).toBe(413);
  });
});
