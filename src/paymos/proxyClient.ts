import type { PaymosDepositNetwork, PaymosEnvironment } from "./catalog.js";
import {
  isValidPaymosCheckoutUrl,
  sanitizeErrorMessage,
  validateExternalOrderId,
  validatePaymentBlock,
  validateProxyUrl,
  type PaymentBlockConfig,
} from "./protocol.js";

export const DEFAULT_PROXY_TIMEOUT_MS = 15_000;
export const MIN_PROXY_TIMEOUT_MS = 1_000;
export const MAX_PROXY_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_PROXY_RESPONSE_BYTES = 65_536; // 64 KiB bounded response

export interface ProxyInvoiceRequestInput {
  proxyUrl: string;
  environment: PaymosEnvironment;
  block: PaymentBlockConfig;
  recordId?: string;
  modelApiKey?: string;
  externalOrderId?: string;
  /** Optional `Authorization` header value for your merchant proxy (e.g. a custom proxy token scheme). */
  authHeader?: string;
  /** Optional additional request headers passed to your merchant proxy. */
  headers?: Record<string, string>;
  /** Optional Fetch credentials mode (e.g. `"include"` for cookie-authenticated proxy endpoints). */
  credentials?: RequestCredentials;
  /** Optional external AbortSignal (combined with the internal timeout controller). */
  signal?: AbortSignal;
  timeoutMs?: number;
  maxResponseBytes?: number;
  allowLocalhostInSandbox?: boolean;
  fetch?: typeof globalThis.fetch;
}

export interface ProxyInvoiceResult {
  readonly invoice_id: string;
  readonly status: string;
  readonly is_test: boolean;
  readonly payment_url: string;
  readonly amount: string;
  readonly currency: string;
  readonly network?: PaymosDepositNetwork;
  readonly external_order_id?: string;
  readonly created_at?: number;
  readonly expires_at?: number;
}

export class PaymosProxyClientError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly title?: string;

  constructor(code: string, message: string, status?: number, title?: string) {
    super(message);
    this.name = "PaymosProxyClientError";
    this.code = code;
    this.status = status;
    this.title = title;
  }
}

const HEADER_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SAFE_ERROR_CODE_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const SECRET_LIKE_CODE_RE = /(?:(?:pk|rk|sk)_(?:live|test)_|whsec_)/i;
const RESERVED_CLIENT_ERROR_CODES = new Set(["aborted"]);

function normalizeProxyErrorCode(candidate: unknown): string | undefined {
  if (typeof candidate !== "string") return undefined;
  const trimmed = candidate.trim();
  if (
    !SAFE_ERROR_CODE_RE.test(trimmed) ||
    SECRET_LIKE_CODE_RE.test(trimmed) ||
    RESERVED_CLIENT_ERROR_CODES.has(trimmed.toLowerCase())
  ) {
    return undefined;
  }
  return trimmed;
}

function parseProxyErrorBody(
  rawText: string,
  status: number,
): { readonly code: string; readonly message: string; readonly title?: string } {
  const fallbackMessage = `Checkout proxy returned HTTP ${status}.`;
  let code = "proxy_http_error";
  let message = fallbackMessage;
  let title: string | undefined;

  try {
    const parsed: unknown = JSON.parse(rawText);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      const record = parsed as Record<string, unknown>;

      // RFC 9457 ProblemDetails fields (primary)
      const problemTitle =
        typeof record.title === "string" ? sanitizeErrorMessage(record.title, [], 120) : "";
      if (problemTitle !== "") {
        title = problemTitle;
      }

      const problemDetail =
        typeof record.detail === "string" ? sanitizeErrorMessage(record.detail, [], 240) : "";
      const problemCode = normalizeProxyErrorCode(record.code);

      if (problemCode !== undefined) {
        code = problemCode;
      }

      if (problemDetail !== "") {
        message = problemDetail;
      } else if (problemTitle !== "") {
        message = problemTitle;
      } else {
        // Graceful fallback for custom merchant proxies returning legacy { error: ... } or { message: ... }
        const legacyError = record.error;
        if (legacyError !== null && typeof legacyError === "object" && !Array.isArray(legacyError)) {
          const legacyRecord = legacyError as Record<string, unknown>;
          const legacyCode = normalizeProxyErrorCode(legacyRecord.code);
          if (code === "proxy_http_error" && legacyCode !== undefined) {
            code = legacyCode;
          }
          const legacyMsg =
            typeof legacyRecord.message === "string"
              ? sanitizeErrorMessage(legacyRecord.message, [], 240)
              : "";
          if (legacyMsg !== "") {
            message = legacyMsg;
          }
        } else if (typeof legacyError === "string") {
          const legacyMsg = sanitizeErrorMessage(legacyError, [], 240);
          if (legacyMsg !== "") {
            message = legacyMsg;
          }
        } else if (typeof record.message === "string") {
          const legacyMsg = sanitizeErrorMessage(record.message, [], 240);
          if (legacyMsg !== "") {
            message = legacyMsg;
          }
        }
      }
    }
  } catch {
    // Keep generic error message without leaking raw upstream text
  }

  return { code, message, title };
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new PaymosProxyClientError(
        "response_too_large",
        `Proxy response exceeded the ${maxBytes}-byte safety limit.`,
      );
    }
    return new TextDecoder("utf-8").decode(buffer);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PaymosProxyClientError(
          "response_too_large",
          `Proxy response exceeded the ${maxBytes}-byte safety limit.`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

function buildProxyHeaders(input: ProxyInvoiceRequestInput): Record<string, string> {
  const headers: Record<string, string> = {};
  const hasAuthHeader = input.authHeader !== undefined && input.authHeader !== "";

  if (input.headers) {
    for (const [key, value] of Object.entries(input.headers)) {
      if (!HEADER_NAME_RE.test(key) || typeof value !== "string" || HEADER_CONTROL_RE.test(value)) {
        throw new PaymosProxyClientError("invalid_header", `Invalid proxy request header "${key}".`);
      }
      const lower = key.toLowerCase();
      if (lower === "content-type" || lower === "accept" || (hasAuthHeader && lower === "authorization")) {
        continue;
      }
      headers[key] = value;
    }
  }

  if (hasAuthHeader) {
    if (typeof input.authHeader !== "string" || HEADER_CONTROL_RE.test(input.authHeader)) {
      throw new PaymosProxyClientError("invalid_header", "Invalid authHeader value.");
    }
    headers.Authorization = input.authHeader;
  }

  headers["Content-Type"] = "application/json";
  headers.Accept = "application/json, application/problem+json";
  return headers;
}

/**
 * Calls the merchant's configured HTTPS signing proxy from the DatoCMS plugin UI.
 * Never holds or transmits Paymos API secrets; enforces strict HTTPS URL validation,
 * redirect blocking, explicit AbortController timeout + external AbortSignal support,
 * bounded response bytes, and pinned Paymos checkout URLs.
 */
export async function requestInvoiceViaProxy(
  input: ProxyInvoiceRequestInput,
): Promise<ProxyInvoiceResult> {
  const urlCheck = validateProxyUrl(input.proxyUrl, {
    environment: input.environment,
    allowLocalhostInSandbox: input.allowLocalhostInSandbox ?? false,
  });
  if (!urlCheck.valid) {
    throw new PaymosProxyClientError("invalid_proxy_url", urlCheck.message);
  }

  const blockCheck = validatePaymentBlock(input.block);
  if (!blockCheck.valid || !blockCheck.normalized) {
    const firstError = Object.values(blockCheck.errors)[0] ?? "Invalid payment block configuration.";
    throw new PaymosProxyClientError("invalid_payment_block", firstError);
  }

  if (!blockCheck.normalized.enabled) {
    throw new PaymosProxyClientError(
      "payment_block_disabled",
      "Payment block is disabled and cannot create an invoice.",
    );
  }

  let validatedExternalOrderId: string | undefined;
  if (input.externalOrderId !== undefined && input.externalOrderId !== "") {
    try {
      validatedExternalOrderId = validateExternalOrderId(input.externalOrderId);
    } catch (error) {
      throw new PaymosProxyClientError(
        "invalid_external_order_id",
        error instanceof Error ? error.message : "Invalid externalOrderId.",
      );
    }
  }

  const timeoutMs = input.timeoutMs ?? DEFAULT_PROXY_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < MIN_PROXY_TIMEOUT_MS ||
    timeoutMs > MAX_PROXY_TIMEOUT_MS
  ) {
    throw new PaymosProxyClientError(
      "invalid_timeout",
      `timeoutMs must be between ${MIN_PROXY_TIMEOUT_MS} and ${MAX_PROXY_TIMEOUT_MS}.`,
    );
  }

  const maxResponseBytes = input.maxResponseBytes ?? DEFAULT_MAX_PROXY_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 256 || maxResponseBytes > 1_048_576) {
    throw new PaymosProxyClientError("invalid_limit", "maxResponseBytes must be between 256 and 1048576.");
  }

  const fetchImpl = input.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new PaymosProxyClientError("fetch_unavailable", "Browser Fetch API is unavailable.");
  }

  if (input.signal?.aborted) {
    throw new PaymosProxyClientError("aborted", "Checkout proxy request was cancelled.");
  }

  const headers = buildProxyHeaders(input);
  const controller = new AbortController();
  let abortReason: "timeout" | "aborted" | null = null;

  const timer = setTimeout(() => {
    abortReason = "timeout";
    controller.abort("timeout");
  }, timeoutMs);

  const onExternalAbort = () => {
    abortReason = "aborted";
    controller.abort("aborted");
  };
  input.signal?.addEventListener("abort", onExternalAbort, { once: true });

  let response: Response;
  let rawText: string;

  try {
    const requestInit: RequestInit = {
      method: "POST",
      headers,
      body: JSON.stringify({
        recordId: input.recordId,
        modelApiKey: input.modelApiKey,
        externalOrderId: validatedExternalOrderId,
        block: blockCheck.normalized,
      }),
      redirect: "error",
      signal: controller.signal,
    };
    if (input.credentials !== undefined) {
      requestInit.credentials = input.credentials;
    }

    response = await fetchImpl(urlCheck.normalizedUrl, requestInit);

    if (response.status >= 300 && response.status < 400) {
      throw new PaymosProxyClientError(
        "redirect_blocked",
        "Checkout proxy redirects are not permitted.",
        response.status,
      );
    }

    rawText = await readBoundedResponseText(response, maxResponseBytes);
  } catch (error) {
    if (error instanceof PaymosProxyClientError) {
      throw error;
    }
    if (abortReason === "aborted") {
      throw new PaymosProxyClientError("aborted", "Checkout proxy request was cancelled.");
    }
    if (
      abortReason === "timeout" ||
      (error instanceof Error && error.name === "AbortError")
    ) {
      throw new PaymosProxyClientError(
        "timeout",
        `Checkout proxy did not respond within ${Math.round(timeoutMs / 1000)}s.`,
      );
    }
    throw new PaymosProxyClientError(
      "network_error",
      "Could not reach the configured HTTPS checkout proxy. Verify CORS and TLS settings.",
    );
  } finally {
    clearTimeout(timer);
    input.signal?.removeEventListener("abort", onExternalAbort);
  }

  if (!response.ok) {
    const parsedError = parseProxyErrorBody(rawText, response.status);
    throw new PaymosProxyClientError(
      parsedError.code,
      parsedError.message,
      response.status,
      parsedError.title,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new PaymosProxyClientError("invalid_json", "Checkout proxy returned invalid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PaymosProxyClientError("invalid_response", "Checkout proxy must return a JSON object.");
  }

  const data = parsed as Record<string, unknown>;
  const invoiceId = typeof data.invoice_id === "string" ? data.invoice_id.trim() : "";
  const status = typeof data.status === "string" ? data.status.trim() : "";
  const paymentUrl = typeof data.payment_url === "string" ? data.payment_url.trim() : "";
  const amount = typeof data.amount === "string" ? data.amount.trim() : blockCheck.normalized.amount;
  const currency = typeof data.currency === "string" ? data.currency.trim() : blockCheck.normalized.currency;
  const isTest = typeof data.is_test === "boolean" ? data.is_test : input.environment === "sandbox";

  if (invoiceId === "" || status === "") {
    throw new PaymosProxyClientError(
      "invalid_response",
      "Checkout proxy response is missing invoice_id or status.",
    );
  }

  if (!isValidPaymosCheckoutUrl(paymentUrl)) {
    throw new PaymosProxyClientError(
      "unsafe_checkout_url",
      "Checkout proxy returned a payment_url outside pay.paymos.io / checkout.paymos.io.",
    );
  }

  return {
    invoice_id: invoiceId,
    status,
    is_test: isTest,
    payment_url: paymentUrl,
    amount,
    currency,
    network: typeof data.network === "string" ? (data.network as PaymosDepositNetwork) : undefined,
    external_order_id: typeof data.external_order_id === "string" ? data.external_order_id : undefined,
    created_at: typeof data.created_at === "number" ? data.created_at : undefined,
    expires_at: typeof data.expires_at === "number" ? data.expires_at : undefined,
  };
}
