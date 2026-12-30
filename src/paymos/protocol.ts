import {
  PAYMOS_CHECKOUT_ALLOWED_HOSTS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_MAX_CUSTOMER_FEE_PERCENT,
  PAYMOS_MIN_CUSTOMER_FEE_PERCENT,
  isAcceptedCryptoAsset,
  isDepositNetwork,
  isDepositOnlyNetwork,
  isValidFiatCurrencyCode,
  type PaymosDepositNetwork,
  type PaymosEnvironment,
  type PaymosPricingMode,
} from "./catalog.js";

export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp";
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_EXTERNAL_ORDER_ID_LENGTH = 128;

export type QueryParamValue = string | number | readonly (string | number)[] | null | undefined;
export type QueryParamsInput = Record<string, QueryParamValue> | URLSearchParams;

export interface SignRequestInput {
  apiKey: string;
  apiSecret: string;
  timestamp: string | number;
  method: string;
  path: string;
  query?: string | QueryParamsInput;
  body?: string | Uint8Array;
}

export interface SignedRequestResult {
  readonly timestamp: string;
  readonly bodyHash: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: {
    readonly Authorization: string;
    readonly [PAYMOS_TIMESTAMP_HEADER]: string;
  };
}

export interface ParsedWebhookHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface VerifyWebhookSignatureInput {
  secret: string | undefined | null;
  signatureHeader: string | undefined | null;
  rawBody: string | Uint8Array;
  nowSeconds?: number;
  toleranceSeconds?: number;
}

export type WebhookVerificationFailureReason =
  | "empty_secret"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export interface BuildWebhookSignatureHeaderInput {
  secret: string;
  timestamp: number;
  rawBody: string | Uint8Array;
  secondarySecret?: string;
}

export interface ValidateProxyUrlOptions {
  environment?: PaymosEnvironment;
  /**
   * Explicitly allow `https://localhost` / `https://127.0.0.1` / `https://[::1]` ONLY in `sandbox`
   * mode. Default is `false` (all loopback, private, and internal addresses are rejected).
   */
  allowLocalhostInSandbox?: boolean;
}

export interface ValidateAllowedOriginOptions {
  /**
   * Permit `http://localhost`, `http://127.0.0.1`, or `http://[::1]` ONLY for local dev testing.
   * Non-loopback `http://` origins and `"*"` are always rejected.
   */
  allowInsecureHttp?: boolean;
}

export type ProxyUrlFailureReason =
  | "empty_url"
  | "invalid_syntax"
  | "insecure_protocol"
  | "credentials_forbidden"
  | "query_or_fragment_forbidden"
  | "path_traversal_forbidden"
  | "private_or_loopback_host"
  | "internal_host";

export type ProxyUrlValidationResult =
  | {
      readonly valid: true;
      readonly normalizedUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: ProxyUrlFailureReason;
      readonly message: string;
    };

export interface PaymentBlockConfig {
  enabled: boolean;
  pricingMode: PaymosPricingMode;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork | "";
  customerFeePercent: number;
  description?: string;
  productTitle?: string;
  externalOrderPrefix?: string;
  environmentOverride?: "inherit" | PaymosEnvironment;
}

export interface PaymentBlockValidationResult {
  readonly valid: boolean;
  readonly errors: Record<string, string>;
  readonly warnings: readonly string[];
  readonly normalized?: PaymentBlockConfig;
}

export interface PluginParameters {
  environment: PaymosEnvironment;
  proxyUrl: string;
  defaultCurrency: string;
  defaultNetwork?: PaymosDepositNetwork | "";
  webhookDisplayUrl?: string;
  projectLabel?: string;
}

export interface PluginParametersValidationResult {
  readonly valid: boolean;
  readonly errors: Record<string, string>;
  readonly warnings: readonly string[];
  readonly normalized?: PluginParameters;
}

const textEncoder = new TextEncoder();
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const CANONICAL_UINT_RE = /^(?:0|[1-9]\d*)$/;
const NON_NEGATIVE_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const EXTERNAL_ORDER_PREFIX_RE = /^[A-Za-z0-9._-]{1,64}$/;
const RESERVED_WIDGET_ORDER_PREFIX_RE = /^wgt_/i;
const FORBIDDEN_SECRET_KEY_RE = /(?:secret|private_?key|payout_?key|^rk_|^sk_)/i;
const FORBIDDEN_SECRET_VALUE_RE = /(?:sk_live_|sk_test_|whsec_|rk_live_|rk_test_)\S+/i;
const REDACT_KEY_PATTERN = /(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9._-]+/gi;
const REDACT_WHSEC_PATTERN = /whsec_[A-Za-z0-9._-]+/gi;
const REDACT_HMAC_AUTH_PATTERN = /HMAC-SHA256\s+[^\s"',;)]+/gi;

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is required.");
  }
  return subtle;
}

function toBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    const out = new Uint8Array(encoded.byteLength);
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(input.byteLength);
  out.set(input);
  return out;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const chunk = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63]! +
      BASE64_ALPHABET[(chunk >>> 12) & 63]! +
      BASE64_ALPHABET[(chunk >>> 6) & 63]! +
      BASE64_ALPHABET[chunk & 63]!;
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const chunk = bytes[i]! << 16;
    out += BASE64_ALPHABET[(chunk >>> 18) & 63]! + BASE64_ALPHABET[(chunk >>> 12) & 63]! + "==";
  } else if (remaining === 2) {
    const chunk = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63]! +
      BASE64_ALPHABET[(chunk >>> 12) & 63]! +
      BASE64_ALPHABET[(chunk >>> 6) & 63]! +
      "=";
  }
  return out;
}

/**
 * Redacts raw Paymos API keys, secrets, webhook secrets, HMAC headers, and arbitrary caller secrets
 * (including JSON-escaped forms), strips control characters, and bounds output length.
 */
export function sanitizeErrorMessage(
  rawMessage: string,
  secrets: readonly string[] = [],
  maxLength = 500,
): string {
  let text = typeof rawMessage === "string" ? rawMessage : String(rawMessage);

  // Redact full HMAC-SHA256 Authorization tokens first so literal key replacement cannot split them.
  text = text.replace(REDACT_HMAC_AUTH_PATTERN, "HMAC-SHA256 [REDACTED]");

  for (const secret of secrets) {
    if (typeof secret !== "string" || secret.length === 0) continue;
    text = text.split(secret).join("[REDACTED]");
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped && jsonEscaped !== secret) {
      text = text.split(jsonEscaped).join("[REDACTED]");
    }
  }

  text = text
    .replace(REDACT_KEY_PATTERN, "[REDACTED_KEY]")
    .replace(REDACT_WHSEC_PATTERN, "[REDACTED_SECRET]")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim();

  if (text.length > maxLength) {
    return `${text.slice(0, Math.max(0, maxLength - 1))}…`;
  }
  return text;
}

/**
 * Constant-time comparison for equal-length byte arrays using a full XOR accumulation loop.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * RFC 3986 percent-encoding (also encodes `!`, `'`, `(`, `)`, `*`).
 */
export function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Encodes a single URI path segment using RFC 3986 rules while rejecting empty,
 * whitespace, control characters, and `.` / `..` dot-segments.
 */
export function encodePathSegment(value: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.trim() === "" ||
    /[\s\u0000-\u001f\u007f]/.test(value) ||
    value === "." ||
    value === ".."
  ) {
    throw new TypeError(
      'Path segment must be a non-empty string without whitespace, control characters, or "." / ".." dot-segments.',
    );
  }
  return rfc3986Encode(value);
}

/**
 * Builds a canonical Paymos query string with RFC 3986 encoding, sorted keys,
 * sorted repeated values, and a leading `?` when non-empty.
 */
export function canonicalizeQuery(params: QueryParamsInput): string {
  const parts: string[] = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map<string, string[]>();
    for (const [key, value] of params.entries()) {
      if (key === "") {
        throw new TypeError("Paymos query parameter key cannot be empty.");
      }
      const list = grouped.get(key);
      if (list) {
        list.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }
    for (const key of [...grouped.keys()].sort()) {
      const values = [...grouped.get(key)!].sort();
      for (const value of values) {
        if (value === "") {
          throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }
    return parts.length === 0 ? "" : `?${parts.join("&")}`;
  }

  for (const key of Object.keys(params).sort()) {
    if (key === "") {
      throw new TypeError("Paymos query parameter key cannot be empty.");
    }
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    const values = Array.isArray(raw) ? [...raw].map(String).sort() : [String(raw)];
    if (values.length === 0) {
      throw new TypeError(`Paymos query filter cannot be empty: ${key}`);
    }
    for (const value of values) {
      if (value === "") {
        throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? "" : `?${parts.join("&")}`;
}

/**
 * Computes lowercase hex SHA-256 over exact UTF-8 or raw bytes using Web Crypto API.
 */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const digest = await getSubtleCrypto().digest("SHA-256", toBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes Paymos canonical request body hash.
 * Returns `""` for an empty body (never `sha256("")`).
 */
export async function computeBodyHash(body?: string | Uint8Array): Promise<string> {
  if (body === undefined) return "";
  if (typeof body === "string") {
    return body.length === 0 ? "" : sha256Hex(body);
  }
  return body.byteLength === 0 ? "" : sha256Hex(body);
}

async function hmacSha256Bytes(
  secret: string | Uint8Array,
  data: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const keyBytes = toBytes(secret);
  if (keyBytes.byteLength === 0) {
    throw new TypeError("HMAC secret must be non-empty.");
  }
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signatureBuffer = await subtle.sign("HMAC", key, data);
  return new Uint8Array(signatureBuffer);
}

function normalizeTimestamp(timestamp: string | number): string {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError("Request timestamp must be a non-negative integer Unix timestamp.");
    }
    return String(timestamp);
  }
  if (typeof timestamp !== "string" || !CANONICAL_UINT_RE.test(timestamp)) {
    throw new TypeError(
      "Request timestamp must be a canonical non-negative integer Unix timestamp string.",
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) {
    throw new TypeError("Request timestamp must be a safe integer Unix timestamp.");
  }
  return timestamp;
}

function normalizeQueryForSigning(query?: string | QueryParamsInput): string {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query === "string") {
    if (CONTROL_CHARS_RE.test(query) || /\s/.test(query) || query.includes("#")) {
      throw new TypeError(
        "Request query must not contain '#', whitespace, or control characters.",
      );
    }
    return query.startsWith("?") ? query : `?${query}`;
  }
  return canonicalizeQuery(query);
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * `Authorization: HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, "{ts}\n{METHOD}\n{path}\n{query}\n{body_hash}"))}`
 */
export async function signRequest(input: SignRequestInput): Promise<SignedRequestResult> {
  if (
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      "apiKey must be a non-empty string without whitespace, control characters, or ':'.",
    );
  }
  if (typeof input.apiSecret !== "string" || input.apiSecret.trim() === "") {
    throw new TypeError("apiSecret must be a non-empty string.");
  }
  if (
    typeof input.method !== "string" ||
    input.method.length === 0 ||
    CONTROL_CHARS_RE.test(input.method) ||
    !/^[A-Za-z]+$/.test(input.method)
  ) {
    throw new TypeError(
      "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
    );
  }
  if (
    typeof input.path !== "string" ||
    !input.path.startsWith("/") ||
    CONTROL_CHARS_RE.test(input.path) ||
    /[?#\s]/.test(input.path) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(input.path)
  ) {
    throw new TypeError(
      "Request path must start with '/' and must not contain dot-segments, '?', '#', whitespace, or control characters.",
    );
  }

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = await computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`;
  const digest = await hmacSha256Bytes(input.apiSecret, toBytes(stringToSign));
  const signature = bytesToBase64(digest);
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}

/**
 * Parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`).
 * Fails closed on empty headers, malformed segments, duplicate/non-integer/leading-zero `t=`,
 * non-64-hex `v1=` entries, or missing `v1=`.
 */
export function parseWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedWebhookHeader | null {
  if (typeof header !== "string" || header.trim() === "") {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const trimmedPart = rawPart.trim();
    if (trimmedPart === "") {
      return null;
    }
    const separator = trimmedPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    const key = trimmedPart.slice(0, separator).trim();
    const value = trimmedPart.slice(separator + 1).trim();
    if (key === "" || value === "") {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !CANONICAL_UINT_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp < 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_RE.test(value)) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export async function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): Promise<string> {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError("Webhook timestamp must be a non-negative integer Unix timestamp.");
  }

  const payload = concatBytes(toBytes(`${timestamp}.`), toBytes(rawBody));
  const digest = await hmacSha256Bytes(secret, payload);
  return bytesToHex(digest);
}

/**
 * Constructs a valid `X-Webhook-Signature` header, optionally including a second `v1=` signature
 * to simulate 24h secret rotation.
 */
export async function buildWebhookSignatureHeader(
  input: BuildWebhookSignatureHeaderInput,
): Promise<string> {
  const primary = await signWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (input.secondarySecret !== undefined && input.secondarySecret.trim() !== "") {
    const secondary = await signWebhookPayload(input.secondarySecret, input.timestamp, input.rawBody);
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={hex}`) fail-closed using Web Crypto API.
 * Supports dual-`v1=` rotation, constant-time byte comparison, and a bounded replay window (`0..86400`, default `300s`).
 */
export async function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): Promise<WebhookVerificationResult> {
  if (typeof input.secret !== "string" || input.secret.trim() === "") {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  const parsed = parseWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const expectedBytes = await hmacSha256Bytes(input.secret, payload);

  let matchedIndex = -1;
  let matchedSignature = "";

  for (let index = 0; index < parsed.signatures.length; index += 1) {
    const candidateHex = parsed.signatures[index]!;
    if (candidateHex.length !== 64) {
      continue;
    }
    const candidateBytes = hexToBytes(candidateHex);
    if (candidateBytes !== null && constantTimeEqual(candidateBytes, expectedBytes)) {
      if (matchedIndex === -1) {
        matchedIndex = index;
        matchedSignature = candidateHex.toLowerCase();
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Validates a non-negative decimal string with 1..20 integer digits and up to 18 fractional digits.
 */
export function isValidNonNegativeDecimalAmount(value: string): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!NON_NEGATIVE_DECIMAL_RE.test(trimmed)) {
    return false;
  }
  return Number.isFinite(Number(trimmed));
}

/**
 * Validates a strictly positive decimal string with 1..20 integer digits and up to 18 fractional digits.
 */
export function isValidDecimalAmount(value: string): boolean {
  if (!isValidNonNegativeDecimalAmount(value)) {
    return false;
  }
  return /[1-9]/.test(value.trim());
}

/**
 * Validates a Paymos `external_order_id` (`1..128` chars, must not start with reserved `wgt_` prefix).
 */
export function validateExternalOrderId(value: unknown): string {
  if (typeof value !== "string") {
    throw new TypeError("external_order_id must be a string.");
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_EXTERNAL_ORDER_ID_LENGTH) {
    throw new TypeError(
      `external_order_id must be 1..${MAX_EXTERNAL_ORDER_ID_LENGTH} characters.`,
    );
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    throw new TypeError("external_order_id must not contain control characters.");
  }
  if (RESERVED_WIDGET_ORDER_PREFIX_RE.test(trimmed)) {
    throw new TypeError("external_order_id must not start with the reserved 'wgt_' prefix.");
  }
  return trimmed;
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    octets.push(value);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isReservedOrPrivateIpv4(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 anycast
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function parseIpv6(rawHost: string): number[] | null {
  if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return null;
  let addr = rawHost.slice(1, -1).toLowerCase();
  if (addr === "" || addr.includes("%")) return null;

  let embeddedIpv4Groups: number[] = [];
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4(addr.slice(lastColon + 1));
    if (!ipv4) return null;
    embeddedIpv4Groups = [(ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]];
    addr = addr.slice(0, lastColon);
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseSide = (segment: string): number[] | null => {
    if (segment === "") return [];
    const groups: number[] = [];
    for (const part of segment.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(Number.parseInt(part, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;

  if (halves.length === 1) {
    const combined = [...left, ...embeddedIpv4Groups];
    return combined.length === 8 ? combined : null;
  }

  const right = parseSide(halves[1]!);
  if (!right) return null;
  const totalSpecified = left.length + right.length + embeddedIpv4Groups.length;
  if (totalSpecified >= 8) return null;
  const zeros = new Array<number>(8 - totalSpecified).fill(0);
  return [...left, ...zeros, ...right, ...embeddedIpv4Groups];
}

function isGlobalUnicastIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  if ((g0 & 0xe000) !== 0x2000) return false;
  if (g0 === 0x2001 && g1 === 0x0000) return false; // Teredo
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return false; // benchmarking
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0010) return false; // ORCHID
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0020) return false; // ORCHIDv2
  if (g0 === 0x2001 && g1 === 0x0db8) return false; // documentation
  if (g0 === 0x2002) return false; // 6to4
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return false; // RFC 9637 documentation
  return true;
}

function isExactLoopbackIpv6(groups: number[]): boolean {
  return (
    groups.length === 8 &&
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  );
}

function isInternalOrBlockedHostname(host: string): boolean {
  return (
    host === "ip6-localhost" ||
    host === "ip6-loopback" ||
    host === "metadata.goog" ||
    host.endsWith(".metadata.goog") ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain") ||
    host === "home.arpa" ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan") ||
    host.endsWith(".corp") ||
    host.endsWith(".intranet") ||
    host.endsWith(".svc")
  );
}

/**
 * Validates a CORS `allowedOrigins` entry strictly.
 * Rejects `"*"`, trailing slashes, paths, queries, fragments, credentials, and non-HTTPS origins.
 * Permits loopback `http://localhost`, `http://127.0.0.1`, or `http://[::1]` ONLY when `allowInsecureHttp: true`.
 */
export function validateAllowedOrigin(
  rawOrigin: string,
  options?: ValidateAllowedOriginOptions,
): string {
  if (typeof rawOrigin !== "string" || rawOrigin.length === 0) {
    throw new TypeError("Each allowedOrigin must be a non-empty origin string.");
  }
  if (rawOrigin === "*" || rawOrigin.includes("*")) {
    throw new TypeError("Wildcard '*' is forbidden in allowedOrigins.");
  }
  if (/[\s\u0000-\u001f\u007f\\]/.test(rawOrigin) || rawOrigin.endsWith("/")) {
    throw new TypeError(
      `Invalid allowedOrigin "${rawOrigin}": must be a canonical origin without trailing slash or whitespace.`,
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw new TypeError(`Invalid allowedOrigin "${rawOrigin}": could not parse URL.`);
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new TypeError(`Invalid allowedOrigin "${rawOrigin}": credentials are forbidden.`);
  }
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    throw new TypeError(
      `Invalid allowedOrigin "${rawOrigin}": origin must not include a path, query, or fragment.`,
    );
  }
  if (parsed.origin !== rawOrigin) {
    throw new TypeError(
      `Invalid allowedOrigin "${rawOrigin}": must exactly match canonical origin "${parsed.origin}".`,
    );
  }

  if (parsed.protocol === "https:") {
    return parsed.origin;
  }

  if (parsed.protocol === "http:" && options?.allowInsecureHttp === true) {
    const host = parsed.hostname.toLowerCase();
    const ipv4 = parseIpv4(host);
    const ipv6 = host.startsWith("[") ? parseIpv6(host) : null;
    const isLoopback =
      host === "localhost" ||
      (ipv4 !== null && ipv4[0] === 127) ||
      (ipv6 !== null && isExactLoopbackIpv6(ipv6));
    if (isLoopback) {
      return parsed.origin;
    }
  }

  throw new TypeError(
    `Invalid allowedOrigin "${rawOrigin}": HTTPS is required (loopback HTTP requires allowInsecureHttp: true).`,
  );
}

/**
 * Strict anti-SSRF validator for Paymos Merchant API base URLs (root path only).
 */
export function isValidPaymosBaseUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  if (/[\s\u0000-\u001f\u007f]/.test(rawUrl)) return false;

  const rawMatch = /^https:\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i.exec(rawUrl);
  if (!rawMatch) return false;

  const checked = validateProxyUrl(rawUrl);
  if (!checked.valid) return false;

  const parsed = new URL(checked.normalizedUrl);
  return parsed.pathname === "/";
}

/**
 * Strict validator for Paymos hosted checkout links returned by a proxy.
 * Pins origin strictly to `https://pay.paymos.io` or `https://checkout.paymos.io`.
 */
export function isValidPaymosCheckoutUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") return false;
  if (/[\s\u0000-\u001f\u007f\\]/.test(rawUrl)) return false;
  const lowerRaw = rawUrl.toLowerCase();
  if (
    rawUrl.includes("..") ||
    lowerRaw.includes("%2e") ||
    lowerRaw.includes("%2f") ||
    lowerRaw.includes("%5c")
  ) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.port !== "") return false;
  const hostname = parsed.hostname.toLowerCase();
  if (!(PAYMOS_CHECKOUT_ALLOWED_HOSTS as readonly string[]).includes(hostname)) {
    return false;
  }
  if (!parsed.pathname.startsWith("/") || parsed.pathname.length < 2 || parsed.pathname.includes("..")) {
    return false;
  }
  return true;
}

/**
 * Strict HTTPS validator for merchant checkout proxy URLs configured in DatoCMS.
 * Always rejects `http://`, embedded credentials (`user:pass@`), query strings, fragments,
 * control characters, backslashes, path traversal, private/RFC1918/metadata IPs, and internal hosts.
 * Rejects loopback (`localhost`, `127.0.0.1`, `[::1]`) by default and in production; loopback is only
 * accepted when both `environment === "sandbox"` and `allowLocalhostInSandbox === true`.
 */
export function validateProxyUrl(
  rawUrl: string,
  options?: ValidateProxyUrlOptions,
): ProxyUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    return {
      valid: false,
      reason: "empty_url",
      message: "Backend checkout proxy URL is required.",
    };
  }

  const trimmed = rawUrl.trim();
  if (/[\s\u0000-\u001f\u007f\\]/.test(trimmed)) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL must not contain whitespace, backslashes, or control characters.",
    };
  }

  if (!/^https:\/\//i.test(trimmed)) {
    return {
      valid: false,
      reason: "insecure_protocol",
      message: "Proxy URL must start with https:// (plain http:// and non-HTTPS schemes are rejected).",
    };
  }

  const authorityMatch = /^https:\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/i.exec(trimmed);
  if (!authorityMatch) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL is not a valid HTTPS URL.",
    };
  }

  const rawAuthority = authorityMatch[1]!;
  const rawPath = authorityMatch[2] ?? "/";
  const rawQuery = authorityMatch[3];
  const rawFragment = authorityMatch[4];

  if (rawAuthority.includes("@")) {
    return {
      valid: false,
      reason: "credentials_forbidden",
      message: "Proxy URL must not embed username or password credentials.",
    };
  }

  if (rawQuery !== undefined || rawFragment !== undefined) {
    return {
      valid: false,
      reason: "query_or_fragment_forbidden",
      message: "Proxy URL must not contain query strings or URL fragments.",
    };
  }

  const rawHostPortMatch = /^(\[[^\]]+\]|[^:[\]]+)(?::(\d{1,5}))?$/.exec(rawAuthority);
  if (!rawHostPortMatch) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL authority contains invalid host or port syntax.",
    };
  }

  const rawHost = rawHostPortMatch[1]!.toLowerCase();
  const rawPort = rawHostPortMatch[2];
  if (rawHost.includes("%")) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL hostname must not contain percent-encoding.",
    };
  }

  if (rawPort !== undefined) {
    if (rawPort.startsWith("0")) {
      return {
        valid: false,
        reason: "invalid_syntax",
        message: "Proxy URL port must not have leading zeros.",
      };
    }
    const portNumber = Number(rawPort);
    if (portNumber < 1 || portNumber > 65535) {
      return {
        valid: false,
        reason: "invalid_syntax",
        message: "Proxy URL port must be between 1 and 65535.",
      };
    }
  }

  const lowerPath = rawPath.toLowerCase();
  if (
    rawPath.includes("..") ||
    lowerPath.includes("%2e") ||
    lowerPath.includes("%2f") ||
    lowerPath.includes("%5c")
  ) {
    return {
      valid: false,
      reason: "path_traversal_forbidden",
      message: "Proxy URL path must not contain traversal segments or encoded slashes.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL could not be parsed.",
    };
  }

  if (parsed.protocol !== "https:") {
    return {
      valid: false,
      reason: "insecure_protocol",
      message: "Proxy URL must use HTTPS.",
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      valid: false,
      reason: "credentials_forbidden",
      message: "Proxy URL must not contain embedded credentials.",
    };
  }

  if (parsed.search !== "" || parsed.hash !== "") {
    return {
      valid: false,
      reason: "query_or_fragment_forbidden",
      message: "Proxy URL must not contain query strings or URL fragments.",
    };
  }

  const allowSandboxLoopback =
    options?.environment === "sandbox" && options?.allowLocalhostInSandbox === true;
  const host = parsed.hostname.toLowerCase();

  if (host === "") {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL must include a hostname.",
    };
  }

  // IPv6 host check
  if (host.startsWith("[") || host.includes(":")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) {
      return {
        valid: false,
        reason: "invalid_syntax",
        message: "Malformed IPv6 host in proxy URL.",
      };
    }
    const groups = parseIpv6(host);
    if (groups === null) {
      return {
        valid: false,
        reason: "invalid_syntax",
        message: "Invalid IPv6 address in proxy URL.",
      };
    }
    if (allowSandboxLoopback && isExactLoopbackIpv6(groups)) {
      return { valid: true, normalizedUrl: parsed.href.replace(/\/+$/, "") || parsed.origin };
    }
    if (!isGlobalUnicastIpv6(groups)) {
      return {
        valid: false,
        reason: "private_or_loopback_host",
        message: "Proxy URL must not target loopback, private, link-local, or non-public IPv6 addresses.",
      };
    }
    return { valid: true, normalizedUrl: parsed.href.replace(/\/+$/, "") || parsed.origin };
  }

  // IPv4 host check
  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    if (rawHost !== host) {
      return {
        valid: false,
        reason: "invalid_syntax",
        message: "Non-canonical IPv4 encodings are rejected.",
      };
    }
    if (allowSandboxLoopback && ipv4[0] === 127) {
      return { valid: true, normalizedUrl: parsed.href.replace(/\/+$/, "") || parsed.origin };
    }
    if (isReservedOrPrivateIpv4(ipv4)) {
      return {
        valid: false,
        reason: "private_or_loopback_host",
        message: "Proxy URL must not target loopback, private, link-local, metadata, or reserved IPv4 addresses.",
      };
    }
    return { valid: true, normalizedUrl: parsed.href.replace(/\/+$/, "") || parsed.origin };
  }

  // Reject trailing/leading/empty dots
  if (rawHost.endsWith(".") || host.endsWith(".") || host.startsWith(".") || host.includes("..")) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL hostname contains invalid dot placement.",
    };
  }

  // Loopback / internal hostnames
  if (host === "localhost") {
    if (allowSandboxLoopback) {
      return { valid: true, normalizedUrl: parsed.href.replace(/\/+$/, "") || parsed.origin };
    }
    return {
      valid: false,
      reason: "private_or_loopback_host",
      message: "Loopback hostnames (localhost) are rejected for public HTTPS proxy URLs.",
    };
  }

  if (isInternalOrBlockedHostname(host)) {
    return {
      valid: false,
      reason: "internal_host",
      message: "Internal or local-only hostnames are rejected.",
    };
  }

  if (!host.includes(".")) {
    return {
      valid: false,
      reason: "internal_host",
      message: "Proxy URL hostname must be a fully qualified domain name.",
    };
  }

  const labels = host.split(".");
  if (labels.some((label) => label.length === 0) || /^\d+$/.test(labels[labels.length - 1]!)) {
    return {
      valid: false,
      reason: "invalid_syntax",
      message: "Proxy URL hostname contains invalid labels.",
    };
  }

  const normalizedPath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  return {
    valid: true,
    normalizedUrl: `${parsed.origin}${normalizedPath}`,
  };
}

/**
 * Validates a CMS editor's Paymos payment block configuration.
 */
export function validatePaymentBlock(input: unknown): PaymentBlockValidationResult {
  const errors: Record<string, string> = {};
  const warnings: string[] = [];

  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    return {
      valid: false,
      errors: { root: "Payment block must be a JSON object." },
      warnings,
    };
  }

  const raw = input as Record<string, unknown>;
  const enabled = typeof raw.enabled === "boolean" ? raw.enabled : true;

  const pricingMode = raw.pricingMode;
  if (pricingMode !== "fiat" && pricingMode !== "crypto") {
    errors.pricingMode = 'Pricing mode must be either "fiat" or "crypto".';
  }

  const rawAmount = typeof raw.amount === "string" ? raw.amount.trim() : "";
  if (!isValidDecimalAmount(rawAmount)) {
    errors.amount = "Amount must be a strictly positive decimal string (e.g. 49.00).";
  }

  const rawCurrency = typeof raw.currency === "string" ? raw.currency.trim().toUpperCase() : "";
  if (pricingMode === "crypto") {
    if (!isAcceptedCryptoAsset(rawCurrency)) {
      errors.currency =
        "Crypto pricing currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.";
    }
  } else if (pricingMode === "fiat") {
    if (!isValidFiatCurrencyCode(rawCurrency)) {
      errors.currency =
        "Fiat pricing currency must be one of the 45 supported fiat currencies (e.g. USD, EUR, GBP).";
    }
  } else if (rawCurrency === "") {
    errors.currency = "Currency is required.";
  }

  const rawNetwork =
    typeof raw.network === "string" ? raw.network.trim().toUpperCase() : "";
  let normalizedNetwork: PaymosDepositNetwork | "" = "";

  if (pricingMode === "fiat") {
    if (rawNetwork !== "") {
      errors.network =
        "Fiat-priced invoices omit network so the payer selects their preferred asset and network at checkout.";
    }
  } else if (rawNetwork !== "") {
    if (!isDepositNetwork(rawNetwork)) {
      errors.network = `Unsupported deposit network "${rawNetwork}". Allowed deposit networks: ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`;
    } else {
      normalizedNetwork = rawNetwork;
      if (isDepositOnlyNetwork(rawNetwork)) {
        warnings.push(
          `${rawNetwork} is a deposit-only network on Paymos (payouts use the 11 withdrawal networks).`,
        );
      }
    }
  }

  const rawFee = raw.customerFeePercent;
  const customerFeePercent =
    rawFee === undefined || rawFee === null
      ? 0
      : typeof rawFee === "number"
        ? rawFee
        : typeof rawFee === "string" && CANONICAL_UINT_RE.test(rawFee.trim())
          ? Number(rawFee.trim())
          : Number.NaN;

  if (
    !Number.isInteger(customerFeePercent) ||
    customerFeePercent < PAYMOS_MIN_CUSTOMER_FEE_PERCENT ||
    customerFeePercent > PAYMOS_MAX_CUSTOMER_FEE_PERCENT
  ) {
    errors.customerFeePercent = "Fee pass-through must be an integer between 0 and 100.";
  }

  let description: string | undefined;
  if (raw.description !== undefined && raw.description !== null && raw.description !== "") {
    if (typeof raw.description !== "string" || CONTROL_CHARS_RE.test(raw.description)) {
      errors.description = "Description must be plain text without control characters.";
    } else if (raw.description.trim().length > 240) {
      errors.description = "Description must be 240 characters or fewer.";
    } else {
      description = raw.description.trim();
    }
  }

  let productTitle: string | undefined;
  if (raw.productTitle !== undefined && raw.productTitle !== null && raw.productTitle !== "") {
    if (typeof raw.productTitle !== "string" || CONTROL_CHARS_RE.test(raw.productTitle)) {
      errors.productTitle = "Product title must be plain text without control characters.";
    } else if (raw.productTitle.trim().length > 120) {
      errors.productTitle = "Product title must be 120 characters or fewer.";
    } else {
      productTitle = raw.productTitle.trim();
    }
  }

  let externalOrderPrefix: string | undefined;
  if (
    raw.externalOrderPrefix !== undefined &&
    raw.externalOrderPrefix !== null &&
    raw.externalOrderPrefix !== ""
  ) {
    if (typeof raw.externalOrderPrefix !== "string") {
      errors.externalOrderPrefix = "Order prefix must be a string.";
    } else {
      const trimmedPrefix = raw.externalOrderPrefix.trim();
      if (!EXTERNAL_ORDER_PREFIX_RE.test(trimmedPrefix)) {
        errors.externalOrderPrefix =
          "Order prefix must use only letters, digits, '.', '_', or '-' (max 64 characters).";
      } else if (RESERVED_WIDGET_ORDER_PREFIX_RE.test(trimmedPrefix)) {
        errors.externalOrderPrefix = "Order prefix must not start with the reserved 'wgt_' prefix.";
      } else {
        externalOrderPrefix = trimmedPrefix;
      }
    }
  }

  const rawEnvOverride = raw.environmentOverride ?? "inherit";
  if (
    rawEnvOverride !== "inherit" &&
    rawEnvOverride !== "sandbox" &&
    rawEnvOverride !== "production"
  ) {
    errors.environmentOverride = 'Environment override must be "inherit", "sandbox", or "production".';
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors, warnings };
  }

  const normalized: PaymentBlockConfig = {
    enabled,
    pricingMode: pricingMode as PaymosPricingMode,
    amount: rawAmount,
    currency: rawCurrency,
    customerFeePercent,
    environmentOverride: rawEnvOverride as "inherit" | PaymosEnvironment,
  };

  if (normalizedNetwork !== "") {
    normalized.network = normalizedNetwork;
  }
  if (description !== undefined) {
    normalized.description = description;
  }
  if (productTitle !== undefined) {
    normalized.productTitle = productTitle;
  }
  if (externalOrderPrefix !== undefined) {
    normalized.externalOrderPrefix = externalOrderPrefix;
  }

  return {
    valid: true,
    errors: {},
    warnings,
    normalized,
  };
}

function detectForbiddenSecret(
  node: unknown,
  visited: Set<object>,
  depth: number,
): string | null {
  if (depth > 16 || node === null || node === undefined) {
    return null;
  }
  if (typeof node === "string") {
    if (FORBIDDEN_SECRET_VALUE_RE.test(node)) {
      return "Detected a Paymos secret or payout key prefix (sk_*, whsec_*, rk_*) in plugin parameters. Remove it and keep all signing secrets strictly server-side.";
    }
    return null;
  }
  if (typeof node !== "object") {
    return null;
  }
  if (visited.has(node)) {
    return null;
  }
  visited.add(node);

  if (Array.isArray(node)) {
    for (const item of node) {
      const found = detectForbiddenSecret(item, visited, depth + 1);
      if (found) return found;
    }
    return null;
  }

  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    if (FORBIDDEN_SECRET_KEY_RE.test(key) && value !== undefined && value !== null && value !== "") {
      return "Never store Paymos API secrets, Payout keys, or webhook secrets in DatoCMS plugin parameters. Keep secrets strictly on your HTTPS server/edge signing proxy.";
    }
    const nestedFound = detectForbiddenSecret(value, visited, depth + 1);
    if (nestedFound) return nestedFound;
  }

  return null;
}

/**
 * Validates global DatoCMS plugin parameters and strictly refuses any raw Paymos API/webhook secrets
 * or payout keys from being stored anywhere in browser-visible DatoCMS parameters.
 */
export function validatePluginParameters(input: unknown): PluginParametersValidationResult {
  const errors: Record<string, string> = {};
  const warnings: string[] = [];

  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    return {
      valid: false,
      errors: { root: "Plugin parameters must be an object." },
      warnings,
    };
  }

  const raw = input as Record<string, unknown>;

  // Hard security guardrail: recursively reject secrets & payout keys in browser-visible parameters
  const secretFinding = detectForbiddenSecret(raw, new Set<object>(), 0);
  if (secretFinding) {
    errors.security = secretFinding;
  }

  const environment =
    raw.environment === "production"
      ? "production"
      : raw.environment === "sandbox"
        ? "sandbox"
        : null;
  if (!environment) {
    errors.environment = 'Environment must be "sandbox" or "production".';
  }

  const proxyCheck = validateProxyUrl(typeof raw.proxyUrl === "string" ? raw.proxyUrl : "", {
    environment: environment ?? "production",
  });
  if (!proxyCheck.valid) {
    errors.proxyUrl = proxyCheck.message;
  }

  const rawCurrency =
    typeof raw.defaultCurrency === "string" ? raw.defaultCurrency.trim().toUpperCase() : "";
  const isCryptoDefault = isAcceptedCryptoAsset(rawCurrency);
  const isFiatDefault = isValidFiatCurrencyCode(rawCurrency);
  if (!isCryptoDefault && !isFiatDefault) {
    errors.defaultCurrency =
      "Default currency must be a supported crypto asset (USDT, USDC, USD1, DAI, XAUT) or one of the 45 supported fiat currencies.";
  }

  const rawNetwork =
    typeof raw.defaultNetwork === "string" ? raw.defaultNetwork.trim().toUpperCase() : "";
  let normalizedNetwork: PaymosDepositNetwork | "" = "";
  if (rawNetwork !== "") {
    if (!isDepositNetwork(rawNetwork)) {
      errors.defaultNetwork = `Unsupported deposit network "${rawNetwork}".`;
    } else {
      normalizedNetwork = rawNetwork;
      if (isDepositOnlyNetwork(rawNetwork)) {
        warnings.push(
          `${rawNetwork} is deposit-only on Paymos. Incoming payments work on all 13 deposit networks; payouts use the 11 withdrawal networks.`,
        );
      }
      if (isFiatDefault) {
        warnings.push(
          "Default currency is fiat; default network applies only when editors switch a payment block to crypto pricing.",
        );
      }
    }
  }

  let normalizedWebhookDisplayUrl: string | undefined;
  if (
    raw.webhookDisplayUrl !== undefined &&
    raw.webhookDisplayUrl !== null &&
    String(raw.webhookDisplayUrl).trim() !== ""
  ) {
    const webhookUrlCheck = validateProxyUrl(String(raw.webhookDisplayUrl), {
      environment: "production",
    });
    if (!webhookUrlCheck.valid) {
      errors.webhookDisplayUrl = `Webhook endpoint display URL must be a valid public HTTPS URL (${webhookUrlCheck.message})`;
    } else {
      normalizedWebhookDisplayUrl = webhookUrlCheck.normalizedUrl;
    }
  }

  let projectLabel: string | undefined;
  if (raw.projectLabel !== undefined && raw.projectLabel !== null && raw.projectLabel !== "") {
    if (typeof raw.projectLabel !== "string" || CONTROL_CHARS_RE.test(raw.projectLabel)) {
      errors.projectLabel = "Project label must be plain text without control characters.";
    } else {
      const trimmedLabel = raw.projectLabel.trim();
      if (trimmedLabel.length > 80) {
        errors.projectLabel = "Project label must be 80 characters or fewer.";
      } else if (trimmedLabel.length > 0) {
        projectLabel = trimmedLabel;
      }
    }
  }

  if (Object.keys(errors).length > 0 || !environment || !proxyCheck.valid) {
    return { valid: false, errors, warnings };
  }

  const normalized: PluginParameters = {
    environment,
    proxyUrl: proxyCheck.normalizedUrl,
    defaultCurrency: rawCurrency,
  };
  if (normalizedNetwork !== "") {
    normalized.defaultNetwork = normalizedNetwork;
  }
  if (normalizedWebhookDisplayUrl !== undefined) {
    normalized.webhookDisplayUrl = normalizedWebhookDisplayUrl;
  }
  if (projectLabel !== undefined) {
    normalized.projectLabel = projectLabel;
  }

  return { valid: true, errors: {}, warnings, normalized };
}

/**
 * Safely parses a DatoCMS JSON field value (stringified JSON or plain object) into a PaymentBlockConfig.
 */
export function parsePaymentBlockJson(raw: unknown): PaymentBlockConfig | null {
  if (raw === null || raw === undefined || raw === "") {
    return null;
  }
  let candidate: unknown = raw;
  if (typeof raw === "string") {
    try {
      candidate = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  const checked = validatePaymentBlock(candidate);
  return checked.valid && checked.normalized ? checked.normalized : null;
}

/**
 * Safely parses global DatoCMS plugin parameters with fallback defaults for initial setup.
 */
export function parsePluginParameters(raw: unknown): Partial<PluginParameters> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const record = raw as Record<string, unknown>;
  const out: Partial<PluginParameters> = {};
  if (record.environment === "sandbox" || record.environment === "production") {
    out.environment = record.environment;
  }
  if (typeof record.proxyUrl === "string") {
    out.proxyUrl = record.proxyUrl;
  }
  if (typeof record.defaultCurrency === "string") {
    out.defaultCurrency = record.defaultCurrency;
  }
  if (typeof record.defaultNetwork === "string") {
    out.defaultNetwork = record.defaultNetwork as PaymosDepositNetwork | "";
  }
  if (typeof record.webhookDisplayUrl === "string") {
    out.webhookDisplayUrl = record.webhookDisplayUrl;
  }
  if (typeof record.projectLabel === "string") {
    out.projectLabel = record.projectLabel;
  }
  return out;
}
