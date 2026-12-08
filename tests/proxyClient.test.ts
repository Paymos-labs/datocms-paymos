import { describe, expect, it, vi } from "vitest";
import type { PaymentBlockConfig } from "../src/paymos/protocol.js";
import {
  PaymosProxyClientError,
  requestInvoiceViaProxy,
} from "../src/paymos/proxyClient.js";

const VALID_BLOCK: PaymentBlockConfig = {
  enabled: true,
  pricingMode: "fiat",
  amount: "49.00",
  currency: "USD",
  customerFeePercent: 0,
  productTitle: "Pro Plan",
};

describe("Browser proxy client (src/paymos/proxyClient.ts)", () => {
  it("creates an invoice via a valid HTTPS proxy, deduplicates authHeader vs lowercase authorization, trims externalOrderId, and verifies pinned payment_url", async () => {
    let seenInit: RequestInit | undefined;
    const fetchMock = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      seenInit = init;
      return new Response(
        JSON.stringify({
          invoice_id: "inv_preview_1",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_preview_1",
          amount: "49.00",
          currency: "USD",
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    });

    const result = await requestInvoiceViaProxy({
      proxyUrl: "https://shop.example.com/api/paymos/checkout",
      environment: "sandbox",
      block: VALID_BLOCK,
      recordId: "item_1",
      modelApiKey: "product",
      externalOrderId: "  order-trim-1  ",
      authHeader: "ProxyToken session-tok-123",
      headers: {
        authorization: "ProxyToken duplicate-should-be-dropped",
        "X-Custom-Client": "datocms",
      },
      credentials: "include",
      fetch: fetchMock,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(seenInit?.redirect).toBe("error");
    expect(seenInit?.credentials).toBe("include");
    const sentHeaders = seenInit?.headers as Record<string, string>;
    expect(sentHeaders.Authorization).toBe("ProxyToken session-tok-123");
    expect("authorization" in sentHeaders).toBe(false);
    expect(sentHeaders["X-Custom-Client"]).toBe("datocms");
    const sentBody = JSON.parse(String(seenInit?.body)) as { externalOrderId?: string };
    expect(sentBody.externalOrderId).toBe("order-trim-1");
    expect(result.invoice_id).toBe("inv_preview_1");
    expect(result.payment_url).toBe("https://pay.paymos.io/i/inv_preview_1");
  });

  it("blocks insecure URLs, disabled blocks, invalid externalOrderId, and 3xx redirects", async () => {
    const fetchMock = vi.fn<typeof globalThis.fetch>();

    for (const badUrl of [
      "http://shop.example.com/api/paymos",
      "https://localhost:3000/api/paymos",
      "https://169.254.169.254/latest",
      "https://user:pass@shop.example.com/api/paymos",
    ]) {
      await expect(
        requestInvoiceViaProxy({
          proxyUrl: badUrl,
          environment: "production",
          block: VALID_BLOCK,
          fetch: fetchMock,
        }),
      ).rejects.toMatchObject({ code: "invalid_proxy_url" });
    }

    await expect(
      requestInvoiceViaProxy({
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        environment: "production",
        block: { ...VALID_BLOCK, enabled: false },
        fetch: fetchMock,
      }),
    ).rejects.toMatchObject({ code: "payment_block_disabled" });

    for (const badOrderId of ["wgt_reserved", "x".repeat(129), "   "]) {
      await expect(
        requestInvoiceViaProxy({
          proxyUrl: "https://shop.example.com/api/paymos/checkout",
          environment: "production",
          block: VALID_BLOCK,
          externalOrderId: badOrderId,
          fetch: fetchMock,
        }),
      ).rejects.toMatchObject({ code: "invalid_external_order_id" });
    }

    expect(fetchMock).not.toHaveBeenCalled();

    const redirectFetch: typeof globalThis.fetch = async () =>
      new Response(null, { status: 307, headers: { Location: "https://evil.example.com" } });

    await expect(
      requestInvoiceViaProxy({
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        environment: "production",
        block: VALID_BLOCK,
        fetch: redirectFetch,
      }),
    ).rejects.toMatchObject({ code: "redirect_blocked" });
  });

  it("rejects untrusted payment_url returned by a misconfigured or malicious proxy", async () => {
    const fetchMock: typeof globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          invoice_id: "inv_evil",
          status: "awaiting_client",
          is_test: false,
          payment_url: "https://phishing.example.com/i/inv_evil",
          amount: "49.00",
          currency: "USD",
        }),
        { status: 201 },
      );

    await expect(
      requestInvoiceViaProxy({
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        environment: "production",
        block: VALID_BLOCK,
        fetch: fetchMock,
      }),
    ).rejects.toMatchObject({ code: "unsafe_checkout_url" });
  });

  it("enforces bounded response size via streaming reader even when reader.cancel() throws", async () => {
    const oversizedChunk = new Uint8Array(2048).fill(65);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(oversizedChunk);
        controller.close();
      },
      cancel() {
        return Promise.reject(new Error("cancel exploded"));
      },
    });

    const fetchMock: typeof globalThis.fetch = async () => new Response(stream, { status: 200 });

    await expect(
      requestInvoiceViaProxy({
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        environment: "sandbox",
        block: VALID_BLOCK,
        maxResponseBytes: 512,
        fetch: fetchMock,
      }),
    ).rejects.toMatchObject({ code: "response_too_large" });
  });

  it("maps post-header stream timeouts to PaymosProxyClientError('timeout') and caller abort to 'aborted'", async () => {
    // External caller abort
    const callerController = new AbortController();
    const hangingFetch: typeof globalThis.fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const abortPromise = requestInvoiceViaProxy({
      proxyUrl: "https://shop.example.com/api/paymos/checkout",
      environment: "sandbox",
      block: VALID_BLOCK,
      signal: callerController.signal,
      timeoutMs: 5_000,
      fetch: hangingFetch,
    });
    callerController.abort();
    await expect(abortPromise).rejects.toMatchObject({ code: "aborted" });

    // Post-header stalling stream times out cleanly as PaymosProxyClientError("timeout")
    const stalledStreamFetch: typeof globalThis.fetch = async (_input, init) => {
      const stalledStream = new ReadableStream<Uint8Array>({
        pull() {
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              const err = new Error("Stream aborted");
              err.name = "AbortError";
              reject(err);
            });
          });
        },
      });
      return new Response(stalledStream, { status: 200 });
    };

    await expect(
      requestInvoiceViaProxy({
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        environment: "sandbox",
        block: VALID_BLOCK,
        timeoutMs: 1_000,
        fetch: stalledStreamFetch,
      }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof PaymosProxyClientError && err.code === "timeout",
    );
  });
});
