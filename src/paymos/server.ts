import {
  PAYMOS_API_BASE_URL,
  PAYMOS_USER_AGENT,
  isAcceptedCryptoAsset,
  isDepositNetwork,
  isValidFiatCurrencyCode,
  type PaymosDepositNetwork,
  type PaymosEnvironment,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_EXTERNAL_ORDER_ID_LENGTH,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  encodePathSegment,
  isValidDecimalAmount,
  isValidNonNegativeDecimalAmount,
  isValidPaymosBaseUrl,
  isValidPaymosCheckoutUrl,
  sanitizeErrorMessage,
  signRequest,
  validateAllowedOrigin,
  validateExternalOrderId,
  validatePaymentBlock,
  verifyWebhookSignature,
  type PaymentBlockConfig,
  type WebhookVerificationResult,
} from "./protocol.js";

export * from "./catalog.js";
export * from "./protocol.js";

export const MIN_SERVER_TIMEOUT_MS = 1_000;
export const MAX_SERVER_TIMEOUT_MS = 120_000;
export const MIN_PAYLOAD_BYTES = 256;
export const MAX_PAYLOAD_BYTES = 10_485_760; // 10 MiB
export const MAX_PRODUCT_QUANTITY = 2_147_483_647;

export interface PaymosInvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface CreatePaymosInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (USDT, USDC, USD1, DAI, XAUT).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. USD, EUR).
   */
  network?: PaymosDepositNetwork | null;
  customer_fee_percent?: number | null;
  client_id?: string | null;
  products?: PaymosInvoiceProduct[] | null;
}

export interface PaymosInvoiceResponse {
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: {
    external_id: string;
    amount: string;
    currency: string;
    network?: PaymosDepositNetwork;
    products?: PaymosInvoiceProduct[];
  };
  created_at: number;
  updated_at: number;
  expires_at?: number;
}

export interface PaymosWebhookEvent {
  event_id: string;
  event_type: string;
  version: number;
  occurred_at: number;
  data: Record<string, unknown>;
}

export interface PaymosServerClientOptions {
  /** Payment key (`pk_test_*` for Sandbox or `pk_live_*` for Production). Payout keys (`rk_*`) are rejected. */
  apiKey: string;
  /** Payment API secret — MUST stay strictly server-side, never in DatoCMS browser parameters. */
  apiSecret: string;
  /** Defaults to `https://api.paymos.io` (serves both Sandbox and Production). */
  baseUrl?: string;
  /** Timeout in ms (`1000..120000`, default `15000`). */
  timeoutMs?: number;
  /** Max upstream response size in bytes (`256..10485760`, default `262144`). */
  maxResponseBytes?: number;
  fetch?: typeof globalThis.fetch;
  clock?: () => number;
}

export interface ProxyInvoiceRequestPayload {
  recordId?: string;
  modelApiKey?: string;
  externalOrderId?: string;
  block: PaymentBlockConfig;
}

export interface ProxyInvoiceSummary {
  invoice_id: string;
  status: PaymosInvoiceStatus;
  is_test: boolean;
  payment_url: string;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork;
  external_order_id: string;
  created_at: number;
  expires_at?: number;
}

export interface CreatePaymosProxyHandlerOptions {
  /** Paymos Payment key (`pk_test_*` or `pk_live_*`). Payout keys (`rk_*`) are rejected. */
  apiKey: string;
  /** Paymos API secret (kept strictly server-side). */
  apiSecret: string;
  /** Paymos project ID (`prj_*`). */
  projectId: string;
  /** Optional custom Paymos API origin (defaults to `https://api.paymos.io`). */
  baseUrl?: string;
  /**
   * Allowlisted HTTPS browser origins permitted to call this proxy from DatoCMS (e.g.
   * `["https://plugins-cdn.datocms.com"]`). Wildcards (`"*"`) and trailing slashes are rejected.
   * When provided, any `POST`/`OPTIONS` carrying a non-allowlisted `Origin` header is rejected with HTTP 403.
   */
  allowedOrigins?: readonly string[];
  /**
   * Permit loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]` entries inside
   * `allowedOrigins` strictly for local development. Defaults to `false`.
   */
  allowInsecureHttp?: boolean;
  /**
   * REQUIRED authorization gate executed before creating any Paymos invoice.
   * Verify a real server-side bearer token, session cookie, or signed DatoCMS token —
   * never rely on the `Origin` header alone. Return `true` to permit or `false` (or a `Response`) to reject.
   */
  authorizeRequest: (request: Request) => Promise<boolean | Response> | boolean | Response;
  /** Max proxy request body size in bytes (`256..10485760`, default `16384`). */
  maxRequestBytes?: number;
  /** Upstream timeout in ms (`1000..120000`, default `15000`). */
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
  clock?: () => number;
}

export interface CreatePaymosWebhookHandlerOptions {
  /** Paymos webhook signing secret (`whsec_*`). */
  secret: string;
  /** Optional Paymos API key (`pk_live_*` / `pk_test_*` / `rk_live_*` / `rk_test_*`) for environment parity enforcement. */
  apiKey?: string;
  /** Optional explicit expected environment (`"production"` | `"live"` | `"sandbox"` | `"test"`). */
  expectedEnvironment?: PaymosEnvironment | "live" | "test";
  /** Replay tolerance in seconds (`0..86400`, default `300`). */
  toleranceSeconds?: number;
  /** Maximum raw webhook body size in bytes (`256..10485760`, default `262144` = 256 KiB). */
  maxBodyBytes?: number;
  /** Clock override in Unix seconds for deterministic tests. */
  nowSeconds?: () => number;
  /** Business logic handler executed only after strict HMAC verification succeeds. */
  onEvent: (
    event: PaymosWebhookEvent,
    rawBody: string,
    verification: Extract<WebhookVerificationResult, { valid: true }>,
  ) => Promise<void> | void;
}

export class PaymosServerError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "PaymosServerError";
    this.status = status;
    this.code = code;
  }
}

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_REQUEST_BYTES = 16_384;
const DEFAULT_MAX_RESPONSE_BYTES = 262_144;
const DEFAULT_MAX_WEBHOOK_BYTES = 262_144;
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const PAYOUT_KEY_PREFIX_RE = /^rk_/i;
const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

function requireBoundedSafeInteger(
  value: unknown,
  name: string,
  min: number,
  max: number,
): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be a safe integer between ${min} and ${max}.`);
  }
  return value;
}

function requireResourceId(value: unknown, fieldName: string): string {
  if (typeof value !== "string") {
    throw new TypeError(`${fieldName} is required.`);
  }
  const trimmed = value.trim();
  if (
    trimmed === "" ||
    trimmed === "." ||
    trimmed === ".." ||
    /[\s\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    throw new TypeError(
      `${fieldName} must be a non-empty string without ".", "..", whitespace, or control characters.`,
    );
  }
  return trimmed;
}

function inferExpectedIsTestFromApiKey(apiKey: unknown): boolean | null {
  if (typeof apiKey !== "string") return null;
  const trimmed = apiKey.trim();
  if (trimmed.startsWith("pk_live_") || trimmed.startsWith("rk_live_")) return false;
  if (trimmed.startsWith("pk_test_") || trimmed.startsWith("rk_test_")) return true;
  return null;
}

function inferExpectedIsTestFromSecret(secret: unknown): boolean | null {
  if (typeof secret !== "string") return null;
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_live_")) return false;
  if (trimmed.startsWith("whsec_test_")) return true;
  return null;
}

function inferExpectedIsTestFromEnvironment(environment: unknown): boolean | null {
  if (typeof environment !== "string") return null;
  const normalized = environment.trim().toLowerCase();
  if (normalized === "live" || normalized === "production") return false;
  if (normalized === "sandbox" || normalized === "test") return true;
  return null;
}

function resolveExpectedWebhookIsTest(input: {
  readonly apiKey?: unknown;
  readonly expectedEnvironment?: unknown;
  readonly secret?: unknown;
}): { readonly ok: true; readonly expectedIsTest: boolean | null } | { readonly ok: false } {
  const fromKey = inferExpectedIsTestFromApiKey(input.apiKey);
  const fromEnv = inferExpectedIsTestFromEnvironment(input.expectedEnvironment);
  const fromSecret = inferExpectedIsTestFromSecret(input.secret);

  const sources = [fromKey, fromEnv, fromSecret].filter((v): v is boolean => v !== null);
  if (sources.length === 0) {
    return { ok: true, expectedIsTest: null };
  }
  const expected = sources[0]!;
  for (let i = 1; i < sources.length; i += 1) {
    if (sources[i] !== expected) {
      return { ok: false };
    }
  }
  return { ok: true, expectedIsTest: expected };
}

function requirePaymentApiKey(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || INVALID_API_KEY_RE.test(value)) {
    throw new TypeError(
      "apiKey must be a non-empty Payment key without whitespace, control characters, or ':'.",
    );
  }
  if (PAYOUT_KEY_PREFIX_RE.test(value)) {
    throw new TypeError(
      "Payout keys (rk_*) are forbidden for checkout invoice creation; use a Payment key (pk_test_* or pk_live_*).",
    );
  }
  return value;
}

async function readBoundedBytes(
  streamOrResponse: {
    body: ReadableStream<Uint8Array> | null;
    arrayBuffer: () => Promise<ArrayBuffer>;
  },
  maxBytes: number,
): Promise<Uint8Array> {
  if (!streamOrResponse.body) {
    const buffer = await streamOrResponse.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new PaymosServerError(413, "payload_too_large", `Payload exceeds ${maxBytes} bytes.`);
    }
    return new Uint8Array(buffer);
  }

  const reader = streamOrResponse.body.getReader();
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
        throw new PaymosServerError(413, "payload_too_large", `Payload exceeds ${maxBytes} bytes.`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function buildCorsHeaders(
  origin: string | null,
  allowedOrigins: ReadonlySet<string> | null,
): Record<string, string> {
  if (!allowedOrigins || allowedOrigins.size === 0 || !origin || !allowedOrigins.has(origin)) {
    return {};
  }
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Proxy-Token",
    Vary: "Origin",
  };
}

const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#";

export interface PaymosProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
}

interface MappedProblem {
  readonly status: number;
  readonly title: string;
  readonly code: string;
  readonly detail: string;
}

function httpStatusTitle(status: number): string {
  switch (status) {
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 409:
      return "Conflict";
    case 413:
      return "Payload Too Large";
    case 422:
      return "Unprocessable Content";
    case 429:
      return "Too Many Requests";
    case 500:
      return "Internal Server Error";
    case 502:
      return "Bad Gateway";
    case 503:
      return "Service Unavailable";
    case 504:
      return "Gateway Timeout";
    default:
      return status >= 500 ? "Bad Gateway" : "Bad Request";
  }
}

const UPSTREAM_CODE_PROBLEM_MAP: Readonly<
  Record<string, { readonly status?: number; readonly code: string; readonly detail: string }>
> = {
  redirect_blocked: {
    status: 502,
    code: "redirect_blocked",
    detail: "Unexpected redirect from Paymos API.",
  },
  invalid_upstream_json: {
    status: 502,
    code: "invalid_upstream_json",
    detail: "Paymos API returned invalid JSON.",
  },
  payload_too_large: {
    status: 502,
    code: "upstream_response_too_large",
    detail: "Paymos API response exceeded the maximum allowed size.",
  },
  validation_failed: {
    code: "validation_failed",
    detail: "Paymos API rejected the invoice parameters.",
  },
  invoice_amount_below_minimum: {
    code: "invoice_amount_below_minimum",
    detail: "Invoice amount is below the minimum allowed by Paymos.",
  },
  invoice_amount_above_maximum: {
    code: "invoice_amount_above_maximum",
    detail: "Invoice amount exceeds the maximum allowed by Paymos.",
  },
  amount_too_many_decimals: {
    code: "amount_too_many_decimals",
    detail: "Invoice amount has too many decimal places.",
  },
  unsupported_currency: {
    code: "unsupported_currency",
    detail: "Requested currency is not supported for this Paymos project.",
  },
  unsupported_network: {
    code: "unsupported_network",
    detail: "Requested deposit network is not supported for this Paymos project.",
  },
  idempotency_conflict: {
    code: "idempotency_conflict",
    detail: "An invoice with this external order ID already exists with different parameters.",
  },
  invoice_idempotency_conflict: {
    code: "invoice_idempotency_conflict",
    detail: "An invoice with this external order ID already exists with different parameters.",
  },
  rate_limited: {
    code: "rate_limited",
    detail: "Paymos API rate limit exceeded. Retry shortly.",
  },
  unauthorized: {
    code: "upstream_unauthorized",
    detail: "Paymos API authentication failed.",
  },
  forbidden: {
    code: "upstream_forbidden",
    detail: "Paymos API refused the request for this project.",
  },
  payment_key_required: {
    code: "upstream_forbidden",
    detail: "Paymos API requires a Payment API key for invoice creation.",
  },
  merchant_suspended: {
    code: "merchant_suspended",
    detail: "Paymos merchant account cannot accept invoices right now.",
  },
  project_not_found: {
    code: "project_not_found",
    detail: "Configured Paymos project was not found.",
  },
};

const UPSTREAM_STATUS_PROBLEM_MAP: Readonly<
  Record<number, { readonly code: string; readonly detail: string }>
> = {
  400: {
    code: "upstream_bad_request",
    detail: "Paymos API rejected the invoice request.",
  },
  401: {
    code: "upstream_unauthorized",
    detail: "Paymos API authentication failed.",
  },
  403: {
    code: "upstream_forbidden",
    detail: "Paymos API refused the invoice request.",
  },
  404: {
    code: "upstream_not_found",
    detail: "Paymos API resource was not found.",
  },
  409: {
    code: "upstream_conflict",
    detail: "Paymos API reported an invoice conflict.",
  },
  422: {
    code: "validation_failed",
    detail: "Paymos API rejected the invoice parameters.",
  },
  429: {
    code: "rate_limited",
    detail: "Paymos API rate limit exceeded. Retry shortly.",
  },
  500: {
    code: "upstream_error",
    detail: "Unable to create Paymos invoice.",
  },
  502: {
    code: "upstream_error",
    detail: "Unable to create Paymos invoice.",
  },
  503: {
    code: "upstream_unavailable",
    detail: "Paymos API is temporarily unavailable.",
  },
  504: {
    code: "upstream_timeout",
    detail: "Paymos API timed out.",
  },
};

function mapUpstreamServerError(error: PaymosServerError): MappedProblem {
  const status = error.status >= 400 && error.status < 600 ? error.status : 502;
  if (Object.prototype.hasOwnProperty.call(UPSTREAM_CODE_PROBLEM_MAP, error.code)) {
    const mapped = UPSTREAM_CODE_PROBLEM_MAP[error.code]!;
    const effectiveStatus = mapped.status ?? status;
    return {
      status: effectiveStatus,
      title: httpStatusTitle(effectiveStatus),
      code: mapped.code,
      detail: mapped.detail,
    };
  }
  if (Object.prototype.hasOwnProperty.call(UPSTREAM_STATUS_PROBLEM_MAP, status)) {
    const fallback = UPSTREAM_STATUS_PROBLEM_MAP[status]!;
    return {
      status,
      title: httpStatusTitle(status),
      code: fallback.code,
      detail: fallback.detail,
    };
  }
  return {
    status,
    title: httpStatusTitle(status),
    code: "upstream_error",
    detail: "Unable to create Paymos invoice.",
  };
}

function problemResponse(
  status: number,
  title: string,
  code: string,
  detail: string,
  extraHeaders?: Record<string, string>,
): Response {
  const body: PaymosProblemDetails = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${code}`,
    title,
    status,
    detail,
    code,
  };
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/problem+json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function sanitizeOrderIdPart(value: string, maxLen: number): string {
  return value.replace(/[^A-Za-z0-9._-]/g, "-").slice(0, maxLen);
}

/**
 * Zero-dependency Web Standards server client for calling Paymos Merchant API (`/v1/*`)
 * from your server/edge proxy using canonical HMAC-SHA256 signing.
 */
export class PaymosServerClient {
  private readonly apiKey: string;
  private readonly apiSecret: string;
  readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly clock: () => number;

  constructor(options: PaymosServerClientOptions) {
    if (!options || typeof options !== "object") {
      throw new TypeError("PaymosServerClient options are required.");
    }
    this.apiKey = requirePaymentApiKey(options.apiKey);
    if (typeof options.apiSecret !== "string" || options.apiSecret.trim() === "") {
      throw new TypeError("apiSecret is required.");
    }
    const baseUrl = options.baseUrl ?? PAYMOS_API_BASE_URL;
    if (!isValidPaymosBaseUrl(baseUrl)) {
      throw new TypeError(
        "baseUrl must be a valid public HTTPS root URL (defaults to https://api.paymos.io).",
      );
    }
    this.apiSecret = options.apiSecret;
    this.baseUrl = new URL(baseUrl).origin;
    this.timeoutMs = requireBoundedSafeInteger(
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      "timeoutMs",
      MIN_SERVER_TIMEOUT_MS,
      MAX_SERVER_TIMEOUT_MS,
    );
    this.maxResponseBytes = requireBoundedSafeInteger(
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      "maxResponseBytes",
      MIN_PAYLOAD_BYTES,
      MAX_PAYLOAD_BYTES,
    );
    const fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new TypeError("A Web Fetch implementation is required.");
    }
    this.fetchImpl = fetchImpl;
    this.clock = options.clock ?? Date.now;
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const upperMethod = method.toUpperCase();
    const bodyText = body === undefined ? "" : JSON.stringify(body);
    const timestamp = Math.floor(this.clock() / 1000).toString();
    const signed = await signRequest({
      apiKey: this.apiKey,
      apiSecret: this.apiSecret,
      timestamp,
      method: upperMethod,
      path,
      query: "",
      body: bodyText,
    });

    const headers = new Headers({
      Authorization: signed.authorization,
      [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
      Accept: "application/json",
      "User-Agent": PAYMOS_USER_AGENT,
    });
    if (bodyText !== "") {
      headers.set("Content-Type", "application/json");
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: upperMethod,
        headers,
        body: bodyText === "" ? undefined : bodyText,
        redirect: "error",
        signal: controller.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        throw new PaymosServerError(
          502,
          "redirect_blocked",
          "Unexpected redirect from Paymos API.",
        );
      }

      const rawBytes = await readBoundedBytes(response, this.maxResponseBytes);
      const rawText = new TextDecoder("utf-8").decode(rawBytes);

      if (!response.ok) {
        let message = `Paymos API returned HTTP ${response.status}.`;
        let code = "paymos_api_error";
        try {
          const parsed = JSON.parse(rawText) as { detail?: string; title?: string; code?: string };
          if (typeof parsed.detail === "string" && parsed.detail !== "") {
            message = parsed.detail;
          } else if (typeof parsed.title === "string" && parsed.title !== "") {
            message = parsed.title;
          }
          if (typeof parsed.code === "string" && parsed.code !== "") {
            code = sanitizeErrorMessage(parsed.code, [this.apiSecret, this.apiKey], 64) || code;
          }
        } catch {
          // Keep safe fallback message
        }
        const safeMessage =
          sanitizeErrorMessage(message, [this.apiSecret, this.apiKey], 500) ||
          `Paymos API returned HTTP ${response.status}.`;
        throw new PaymosServerError(response.status, code, safeMessage);
      }

      try {
        return JSON.parse(rawText) as T;
      } catch {
        throw new PaymosServerError(502, "invalid_upstream_json", "Paymos API returned invalid JSON.");
      }
    } finally {
      clearTimeout(timer);
    }
  }

  async createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceResponse> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Invoice input object is required.");
    }
    if (typeof input.project_id !== "string" || input.project_id.trim() === "") {
      throw new TypeError("project_id is required.");
    }
    if (!isValidDecimalAmount(input.amount)) {
      throw new TypeError("amount must be a strictly positive decimal string.");
    }
    if (typeof input.currency !== "string" || input.currency.trim() === "") {
      throw new TypeError("currency must be a non-empty string.");
    }
    const currency = input.currency.trim().toUpperCase();
    const isCrypto = isAcceptedCryptoAsset(currency);
    const isFiat = isValidFiatCurrencyCode(currency);
    if (!isCrypto && !isFiat) {
      throw new TypeError(
        `Unsupported Paymos currency "${currency}". Use one of the 4 stablecoins (USDT, USDC, USD1, DAI), gold-backed XAUT, or a supported fiat currency.`,
      );
    }

    const externalOrderId = validateExternalOrderId(input.external_order_id);

    const payload: Record<string, unknown> = {
      project_id: input.project_id.trim(),
      amount: input.amount.trim(),
      currency,
      external_order_id: externalOrderId,
    };

    // Fiat-priced invoices omit `network` on the wire so the payer selects asset + network at checkout.
    if (isCrypto && input.network) {
      if (typeof input.network !== "string") {
        throw new TypeError("network must be a string.");
      }
      const normalizedNetwork = input.network.trim().toUpperCase();
      if (!isDepositNetwork(normalizedNetwork)) {
        throw new TypeError(`Unsupported deposit network: ${normalizedNetwork}`);
      }
      payload.network = normalizedNetwork;
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        typeof input.customer_fee_percent !== "number" ||
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new TypeError("customer_fee_percent must be an integer between 0 and 100.");
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (input.client_id !== undefined && input.client_id !== null) {
      if (typeof input.client_id !== "string") {
        throw new TypeError("client_id must be a string.");
      }
      if (input.client_id.trim() !== "") {
        payload.client_id = input.client_id.trim();
      }
    }

    if (input.products && input.products.length > 0) {
      if (!Array.isArray(input.products) || input.products.length > 50) {
        throw new TypeError("products may contain at most 50 items.");
      }
      payload.products = input.products.map((item) => {
        if (!item || typeof item !== "object") {
          throw new TypeError("Each product item must be an object.");
        }
        if (typeof item.title !== "string" || item.title.trim() === "") {
          throw new TypeError("Product title must be a non-empty string.");
        }
        if (
          typeof item.quantity !== "number" ||
          !Number.isSafeInteger(item.quantity) ||
          item.quantity < 1 ||
          item.quantity > MAX_PRODUCT_QUANTITY
        ) {
          throw new TypeError(
            `Product quantity must be an integer between 1 and ${MAX_PRODUCT_QUANTITY}.`,
          );
        }
        if (!isValidNonNegativeDecimalAmount(item.unit_amount)) {
          throw new TypeError("Product unit_amount must be a non-negative decimal string.");
        }
        const normalizedItem: PaymosInvoiceProduct = {
          title: item.title.trim(),
          quantity: item.quantity,
          unit_amount: item.unit_amount.trim(),
        };
        if (
          item.description !== undefined &&
          item.description !== null &&
          typeof item.description === "string" &&
          item.description.trim() !== ""
        ) {
          normalizedItem.description = item.description.trim();
        }
        return normalizedItem;
      });
    }

    return this.request<PaymosInvoiceResponse>("POST", "/v1/invoices", payload);
  }

  async getInvoice(invoiceId: string): Promise<PaymosInvoiceResponse> {
    const id = requireResourceId(invoiceId, "invoiceId");
    return this.request<PaymosInvoiceResponse>(
      "GET",
      `/v1/invoices/${encodePathSegment(id)}`,
    );
  }

  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceResponse> {
    const id = requireResourceId(invoiceId, "invoiceId");
    if (typeof reason !== "string") {
      throw new TypeError("reason must be a string.");
    }
    const trimmedReason = reason.trim();
    if (trimmedReason.length < 1 || trimmedReason.length > 500) {
      throw new TypeError("reason must be 1..500 characters.");
    }
    return this.request<PaymosInvoiceResponse>(
      "POST",
      `/v1/invoices/${encodePathSegment(id)}/cancel`,
      { reason: trimmedReason },
    );
  }

  async getTime(): Promise<{ server_time: number }> {
    return this.request<{ server_time: number }>("GET", "/v1/time");
  }
}

function buildAutoExternalOrderId(prefix: string, recordId: string | undefined, unixSec: number): string {
  const tsPart = String(Math.max(0, Math.floor(unixSec)));
  const safePrefix = sanitizeOrderIdPart(prefix, 64) || "datocms";
  const maxRecordLen = Math.max(
    1,
    MAX_EXTERNAL_ORDER_ID_LENGTH - safePrefix.length - tsPart.length - 2,
  );
  const recordPart = recordId ? sanitizeOrderIdPart(recordId, maxRecordLen) || "preview" : "preview";
  const candidate = `${safePrefix}-${recordPart.slice(0, maxRecordLen)}-${tsPart}`;
  return validateExternalOrderId(candidate);
}

/**
 * Creates a Web Standards Request -> Response handler that signs Paymos invoice creation
 * server-side on behalf of the DatoCMS plugin (keeping `apiSecret` strictly off the browser).
 * Requires an explicit `authorizeRequest` gate so the proxy can never fail open.
 */
export function createPaymosInvoiceProxyHandler(
  options: CreatePaymosProxyHandlerOptions,
): (request: Request) => Promise<Response> {
  if (!options || typeof options !== "object") {
    throw new TypeError("createPaymosInvoiceProxyHandler options are required.");
  }
  if (typeof options.projectId !== "string" || options.projectId.trim() === "") {
    throw new TypeError("projectId is required.");
  }
  if (typeof options.authorizeRequest !== "function") {
    throw new TypeError(
      "authorizeRequest is required and must be a function (checkout proxy must not fail open).",
    );
  }

  let allowedOriginSet: ReadonlySet<string> | null = null;
  if (options.allowedOrigins !== undefined) {
    if (!Array.isArray(options.allowedOrigins)) {
      throw new TypeError("allowedOrigins must be an array of canonical origin strings.");
    }
    const normalized = new Set<string>();
    for (const rawOrigin of options.allowedOrigins) {
      normalized.add(
        validateAllowedOrigin(rawOrigin, { allowInsecureHttp: options.allowInsecureHttp === true }),
      );
    }
    allowedOriginSet = normalized;
  }

  const maxRequestBytes = requireBoundedSafeInteger(
    options.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES,
    "maxRequestBytes",
    MIN_PAYLOAD_BYTES,
    MAX_PAYLOAD_BYTES,
  );

  const client = new PaymosServerClient({
    apiKey: options.apiKey,
    apiSecret: options.apiSecret,
    baseUrl: options.baseUrl,
    timeoutMs: options.timeoutMs,
    fetch: options.fetch,
    clock: options.clock,
  });

  return async (request: Request): Promise<Response> => {
    const requestOrigin = request.headers.get("origin");
    const corsHeaders = buildCorsHeaders(requestOrigin, allowedOriginSet);

    // If allowedOrigins is configured and a browser Origin header is present but not allowlisted, fail closed 403.
    if (
      allowedOriginSet &&
      allowedOriginSet.size > 0 &&
      requestOrigin !== null &&
      !allowedOriginSet.has(requestOrigin)
    ) {
      return problemResponse(
        403,
        "Forbidden",
        "origin_forbidden",
        "Request origin is not permitted.",
      );
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== "POST") {
      return problemResponse(
        405,
        "Method Not Allowed",
        "method_not_allowed",
        "Use POST.",
        corsHeaders,
      );
    }

    try {
      const authResult = await options.authorizeRequest(request);
      if (authResult instanceof Response) {
        return authResult;
      }
      if (!authResult) {
        return problemResponse(
          401,
          "Unauthorized",
          "unauthorized",
          "Proxy request is not authorized.",
          corsHeaders,
        );
      }
    } catch {
      return problemResponse(
        403,
        "Forbidden",
        "authorization_error",
        "Proxy authorization check failed.",
        corsHeaders,
      );
    }

    let payload: ProxyInvoiceRequestPayload;
    try {
      const rawBytes = await readBoundedBytes(request, maxRequestBytes);
      const rawText = STRICT_UTF8_DECODER.decode(rawBytes);
      const parsed: unknown = JSON.parse(rawText);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return problemResponse(
          400,
          "Bad Request",
          "invalid_payload",
          "Request body must be a JSON object.",
          corsHeaders,
        );
      }
      payload = parsed as ProxyInvoiceRequestPayload;
    } catch (error) {
      if (error instanceof PaymosServerError && error.status === 413) {
        return problemResponse(
          413,
          "Payload Too Large",
          "payload_too_large",
          "Request body exceeds the maximum allowed size.",
          corsHeaders,
        );
      }
      return problemResponse(
        400,
        "Bad Request",
        "invalid_json",
        "Request body must be valid UTF-8 JSON.",
        corsHeaders,
      );
    }

    const blockCheck = validatePaymentBlock(payload.block);
    if (!blockCheck.valid || !blockCheck.normalized) {
      return problemResponse(
        400,
        "Bad Request",
        "validation_failed",
        "Invalid Paymos payment block configuration.",
        corsHeaders,
      );
    }

    const block = blockCheck.normalized;
    if (!block.enabled) {
      return problemResponse(
        400,
        "Bad Request",
        "payment_block_disabled",
        "Payment block is disabled and cannot create an invoice.",
        corsHeaders,
      );
    }

    let externalOrderId: string;
    try {
      if (
        payload.externalOrderId !== undefined &&
        payload.externalOrderId !== null &&
        payload.externalOrderId !== ""
      ) {
        externalOrderId = validateExternalOrderId(payload.externalOrderId);
      } else {
        externalOrderId = buildAutoExternalOrderId(
          block.externalOrderPrefix ?? "datocms",
          typeof payload.recordId === "string" ? payload.recordId : undefined,
          (options.clock ?? Date.now)() / 1000,
        );
      }
    } catch {
      return problemResponse(
        400,
        "Bad Request",
        "invalid_external_order_id",
        "Invalid external_order_id.",
        corsHeaders,
      );
    }

    const products: PaymosInvoiceProduct[] | undefined = block.productTitle
      ? [
          {
            title: block.productTitle,
            description: block.description,
            quantity: 1,
            unit_amount: block.amount,
          },
        ]
      : undefined;

    try {
      const invoice = await client.createInvoice({
        project_id: options.projectId,
        amount: block.amount,
        currency: block.currency,
        external_order_id: externalOrderId,
        network: block.pricingMode === "crypto" && block.network ? block.network : undefined,
        customer_fee_percent: block.customerFeePercent,
        products,
      });

      if (!isValidPaymosCheckoutUrl(invoice.payment_url)) {
        return problemResponse(
          502,
          "Bad Gateway",
          "invalid_checkout_url",
          "Upstream returned an unexpected checkout URL.",
          corsHeaders,
        );
      }

      const summary: ProxyInvoiceSummary = {
        invoice_id: invoice.invoice_id,
        status: invoice.status,
        is_test: invoice.is_test,
        payment_url: invoice.payment_url,
        amount: invoice.order.amount,
        currency: invoice.order.currency,
        network: invoice.order.network,
        external_order_id: invoice.order.external_id,
        created_at: invoice.created_at,
        expires_at: invoice.expires_at,
      };

      return jsonResponse(summary, 201, corsHeaders);
    } catch (error) {
      if (error instanceof PaymosServerError) {
        const mapped = mapUpstreamServerError(error);
        return problemResponse(
          mapped.status,
          mapped.title,
          mapped.code,
          mapped.detail,
          corsHeaders,
        );
      }
      return problemResponse(
        502,
        "Bad Gateway",
        "upstream_error",
        "Unable to create Paymos invoice.",
        corsHeaders,
      );
    }
  };
}

/**
 * Creates a fail-closed Web Standards Request -> Response handler for Paymos webhooks.
 * Verifies `X-Webhook-Signature` over exact raw request bytes before UTF-8 decoding and JSON parsing.
 */
export function createPaymosWebhookHandler(
  options: CreatePaymosWebhookHandlerOptions,
): (request: Request) => Promise<Response> {
  if (!options || typeof options !== "object") {
    throw new TypeError("createPaymosWebhookHandler options are required.");
  }
  if (typeof options.onEvent !== "function") {
    throw new TypeError("onEvent handler must be a function.");
  }

  const maxBodyBytes = requireBoundedSafeInteger(
    options.maxBodyBytes ?? DEFAULT_MAX_WEBHOOK_BYTES,
    "maxBodyBytes",
    MIN_PAYLOAD_BYTES,
    MAX_PAYLOAD_BYTES,
  );
  const toleranceSeconds = requireBoundedSafeInteger(
    options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    "toleranceSeconds",
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
  );

  if (
    options.expectedEnvironment !== undefined &&
    inferExpectedIsTestFromEnvironment(options.expectedEnvironment) === null
  ) {
    throw new TypeError(
      'expectedEnvironment must be "production", "live", "sandbox", or "test" when provided.',
    );
  }

  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") {
      return problemResponse(405, "Method Not Allowed", "method_not_allowed", "Use POST.");
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedBytes(request, maxBodyBytes);
    } catch (error) {
      if (error instanceof PaymosServerError && error.status === 413) {
        return problemResponse(
          413,
          "Payload Too Large",
          "payload_too_large",
          "Request body exceeds the maximum allowed size.",
        );
      }
      return problemResponse(400, "Bad Request", "read_error", "Failed to read webhook body.");
    }

    let nowSeconds: number;
    try {
      nowSeconds = options.nowSeconds ? options.nowSeconds() : Math.floor(Date.now() / 1000);
    } catch {
      return problemResponse(
        401,
        "Unauthorized",
        "invalid_signature",
        "Webhook signature verification failed.",
      );
    }

    const signatureHeader = request.headers.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
    const verification = await verifyWebhookSignature({
      secret: options.secret,
      signatureHeader,
      rawBody: rawBytes,
      nowSeconds,
      toleranceSeconds,
    });

    if (!verification.valid) {
      // Uniform 401 across all verification failure reasons so unauthenticated callers
      // cannot distinguish missing/invalid server secret configuration from bad signatures.
      return problemResponse(
        401,
        "Unauthorized",
        "invalid_signature",
        "Webhook signature verification failed.",
      );
    }

    let rawText: string;
    try {
      rawText = STRICT_UTF8_DECODER.decode(rawBytes);
    } catch {
      return problemResponse(
        400,
        "Bad Request",
        "invalid_utf8",
        "Webhook payload is not valid UTF-8.",
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return problemResponse(
        400,
        "Bad Request",
        "invalid_json",
        "Webhook payload is not valid JSON.",
      );
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return problemResponse(
        400,
        "Bad Request",
        "invalid_payload",
        "Webhook payload must be a JSON object.",
      );
    }

    const record = parsed as Record<string, unknown>;
    if (
      typeof record.event_id !== "string" ||
      record.event_id.trim() === "" ||
      typeof record.event_type !== "string" ||
      record.event_type.trim() === "" ||
      typeof record.version !== "number" ||
      !Number.isSafeInteger(record.version) ||
      record.version < 1 ||
      typeof record.occurred_at !== "number" ||
      !Number.isSafeInteger(record.occurred_at) ||
      record.occurred_at < 0 ||
      typeof record.data !== "object" ||
      record.data === null ||
      Array.isArray(record.data)
    ) {
      return problemResponse(
        400,
        "Bad Request",
        "invalid_payload",
        "Webhook event envelope is invalid or missing required fields.",
      );
    }

    const event: PaymosWebhookEvent = {
      event_id: record.event_id.trim(),
      event_type: record.event_type.trim(),
      version: record.version,
      occurred_at: record.occurred_at,
      data: record.data as Record<string, unknown>,
    };

    const envResolution = resolveExpectedWebhookIsTest({
      apiKey: options.apiKey,
      expectedEnvironment: options.expectedEnvironment,
      secret: options.secret,
    });
    if (!envResolution.ok) {
      return problemResponse(
        403,
        "Forbidden",
        "environment_mismatch",
        "Webhook signing secret conflicts with configured Paymos environment.",
      );
    }
    if (envResolution.expectedIsTest !== null) {
      const hasOwnIsTest = Object.prototype.hasOwnProperty.call(event.data, "is_test");
      if (
        !hasOwnIsTest ||
        typeof event.data.is_test !== "boolean" ||
        event.data.is_test !== envResolution.expectedIsTest
      ) {
        return problemResponse(
          403,
          "Forbidden",
          "environment_mismatch",
          "Webhook event environment does not match configured Paymos environment.",
        );
      }
    }

    try {
      await options.onEvent(event, rawText, verification);
    } catch {
      return problemResponse(
        500,
        "Internal Server Error",
        "webhook_handler_error",
        "Webhook event processing failed.",
      );
    }
    return jsonResponse({ received: true, event_id: event.event_id }, 200);
  };
}
