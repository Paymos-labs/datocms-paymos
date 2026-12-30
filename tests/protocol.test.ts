import { describe, expect, it } from "vitest";
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  getAssetCategoryLabel,
  isAcceptedCryptoAsset,
  isDepositNetwork,
  isDepositOnlyNetwork,
  isGoldBackedAsset,
  isStablecoin,
  isValidFiatCurrencyCode,
  isWithdrawalNetwork,
} from "../src/paymos/catalog.js";
import {
  PAYMOS_TIMESTAMP_HEADER,
  buildWebhookSignatureHeader,
  canonicalizeQuery,
  computeBodyHash,
  constantTimeEqual,
  encodePathSegment,
  isValidDecimalAmount,
  isValidPaymosBaseUrl,
  isValidPaymosCheckoutUrl,
  parsePaymentBlockJson,
  parseWebhookSignatureHeader,
  rfc3986Encode,
  sanitizeErrorMessage,
  sha256Hex,
  signRequest,
  signWebhookPayload,
  validateAllowedOrigin,
  validateExternalOrderId,
  validatePaymentBlock,
  validatePluginParameters,
  validateProxyUrl,
  verifyWebhookSignature,
} from "../src/paymos/protocol.js";

// =============================================================================
// Canonical vectors pinned verbatim from plugins/sdk-conformance/contract.json
// =============================================================================
const VECTOR_POST_SIGNING = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "POST",
  path: "/v1/invoices",
  query: "",
  body: '{"amount":"10.00"}',
  bodySha256: "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
  signature: "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
};

const VECTOR_POST_EMPTY_BODY = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "POST",
  path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
  query: "",
  body: "",
  bodySha256: "",
  signature: "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
  authorization: "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
};

const VECTOR_GET_QUERY = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "GET",
  path: "/v1/invoices",
  query: "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
  body: "",
  signature: "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
};

const VECTOR_WEBHOOK = {
  secret: "whsec_test_secret",
  timestamp: 1700000000,
  now: 1700000000,
  toleranceSeconds: 300,
  rawBody:
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
  signature: "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  header:
    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
};

const TON_WEBHOOK_SECRET = "whsec_sdk_fixture";
const TON_WEBHOOK_NOW = 1700000000;

const TON_WEBHOOK_VECTORS = [
  {
    name: "invoice_raw",
    eventId: "evt_invoice_raw",
    eventType: "invoice.paid",
    version: 1,
    header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
    rawBody:
      '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    expectPath: ["payment", "address"],
    expectValue: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
  },
  {
    name: "withdrawal_raw",
    eventId: "evt_withdrawal_raw",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
    rawBody:
      '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expectPath: ["destination_address"],
    expectValue: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
  },
  {
    name: "refund_raw",
    eventId: "evt_refund_raw",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
    rawBody:
      '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
    expectPath: ["mode"],
    expectValue: "overpayment",
  },
  {
    name: "channel_deposit_raw",
    eventId: "evt_channel_deposit_raw",
    eventType: "payment_channel.deposit.confirmed",
    version: 1,
    header: "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
    rawBody:
      '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expectPath: ["gross"],
    expectValue: "10.50",
  },
  {
    name: "invoice_friendly",
    eventId: "evt_invoice_friendly",
    eventType: "invoice.paid",
    version: 1,
    header: "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
    rawBody:
      '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    expectPath: ["payment", "address"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
  {
    name: "withdrawal_friendly",
    eventId: "evt_withdrawal_friendly",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
    rawBody:
      '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectPath: ["destination_address"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
  {
    name: "refund_friendly",
    eventId: "evt_refund_friendly",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
    rawBody:
      '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    expectPath: ["type"],
    expectValue: "refund",
  },
  {
    name: "channel_deposit_friendly",
    eventId: "evt_channel_deposit_friendly",
    eventType: "payment_channel.deposit.confirmed",
    version: 1,
    header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
    rawBody:
      '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectPath: ["contract_address"],
    expectValue: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
  },
  {
    name: "invoice_v1",
    eventId: "evt_invoice_v1",
    eventType: "invoice.paid",
    version: 1,
    header: "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
    rawBody:
      '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    expectPath: ["payment", "expected"],
    expectValue: "10.50",
  },
  {
    name: "withdrawal_v1",
    eventId: "evt_withdrawal_v1",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
    rawBody:
      '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expectPath: ["amount"],
    expectValue: "10.50",
  },
  {
    name: "refund_v1",
    eventId: "evt_refund_v1",
    eventType: "withdrawal.completed",
    version: 1,
    header: "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
    rawBody:
      '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expectPath: ["invoice_id"],
    expectValue: "inv_1",
  },
  {
    name: "channel_deposit_v1",
    eventId: "evt_channel_deposit_v1",
    eventType: "payment_channel.deposit.confirmed",
    version: 1,
    header: "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
    rawBody:
      '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expectPath: ["network"],
    expectValue: "TON",
  },
  {
    name: "invoice_v2",
    eventId: "evt_invoice_v2",
    eventType: "invoice.paid",
    version: 2,
    header: "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
    rawBody:
      '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    expectPath: ["payment", "address"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
  {
    name: "withdrawal_v2",
    eventId: "evt_withdrawal_v2",
    eventType: "withdrawal.completed",
    version: 2,
    header: "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
    rawBody:
      '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectPath: ["destination_address"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
  {
    name: "refund_v2",
    eventId: "evt_refund_v2",
    eventType: "withdrawal.completed",
    version: 2,
    header: "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
    rawBody:
      '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectPath: ["first_sender"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
  {
    name: "channel_deposit_v2",
    eventId: "evt_channel_deposit_v2",
    eventType: "payment_channel.deposit.confirmed",
    version: 2,
    header: "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
    rawBody:
      '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectPath: ["source_address"],
    expectValue: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  },
] as const;

function readPath(obj: Record<string, unknown>, path: readonly string[]): unknown {
  let cursor: unknown = obj;
  for (const key of path) {
    cursor = (cursor as Record<string, unknown>)[key];
  }
  return cursor;
}

describe("Paymos product catalog truths", () => {
  it("lists 4 stablecoins separately from the 1 gold-backed asset, 45 fiat currencies, and 13 deposit / 11 withdrawal networks", () => {
    const goldAsset = "XAUT";

    expect(PAYMOS_API_BASE_URL).toBe("https://api.paymos.io");
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual([goldAsset]);
    expect(PAYMOS_ACCEPTED_ASSETS).toHaveLength(5);
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);

    expect(isStablecoin("USDT")).toBe(true);
    expect(isStablecoin(goldAsset)).toBe(false);
    expect(isGoldBackedAsset(goldAsset)).toBe(true);
    expect(getAssetCategoryLabel(goldAsset)).toBe("gold-backed");
    expect(getAssetCategoryLabel("USDC")).toBe("stablecoin");
    expect(getAssetCategoryLabel("USD")).toBe("fiat");
    expect(isAcceptedCryptoAsset(goldAsset)).toBe(true);
    expect(isAcceptedCryptoAsset("USD")).toBe(false);

    expect(isValidFiatCurrencyCode("MXN")).toBe(true);
    expect(isValidFiatCurrencyCode("INR")).toBe(true);
    expect(isValidFiatCurrencyCode("SEK")).toBe(true);
    expect(isValidFiatCurrencyCode("BTC")).toBe(false);
    expect(isValidFiatCurrencyCode("ETH")).toBe(false);

    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);

    for (const depositOnly of ["NEAR", "SUI"]) {
      expect(isDepositNetwork(depositOnly)).toBe(true);
      expect(isWithdrawalNetwork(depositOnly)).toBe(false);
      expect(isDepositOnlyNetwork(depositOnly)).toBe(true);
    }
    expect(isWithdrawalNetwork("TRC20")).toBe(true);
    expect(isDepositOnlyNetwork("TRC20")).toBe(false);
  });
});

describe("Paymos HMAC-SHA256 request signing conformance vectors (contract.json)", () => {
  it("pins post_signing verbatim", async () => {
    expect(await sha256Hex(VECTOR_POST_SIGNING.body)).toBe(VECTOR_POST_SIGNING.bodySha256);

    const signed = await signRequest({
      apiKey: VECTOR_POST_SIGNING.apiKey,
      apiSecret: VECTOR_POST_SIGNING.apiSecret,
      timestamp: VECTOR_POST_SIGNING.timestamp,
      method: VECTOR_POST_SIGNING.method,
      path: VECTOR_POST_SIGNING.path,
      query: VECTOR_POST_SIGNING.query,
      body: VECTOR_POST_SIGNING.body,
    });

    expect(signed.bodyHash).toBe(VECTOR_POST_SIGNING.bodySha256);
    expect(signed.signature).toBe(VECTOR_POST_SIGNING.signature);
    expect(signed.authorization).toBe(VECTOR_POST_SIGNING.authorization);
    expect(signed.headers.Authorization).toBe(VECTOR_POST_SIGNING.authorization);
    expect(signed.headers[PAYMOS_TIMESTAMP_HEADER]).toBe(VECTOR_POST_SIGNING.timestamp);
  });

  it("pins post_empty_body_signing verbatim (empty body hashes to '', never sha256(''))", async () => {
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");
    expect(await computeBodyHash(undefined)).toBe("");

    const signed = await signRequest({
      apiKey: VECTOR_POST_EMPTY_BODY.apiKey,
      apiSecret: VECTOR_POST_EMPTY_BODY.apiSecret,
      timestamp: VECTOR_POST_EMPTY_BODY.timestamp,
      method: VECTOR_POST_EMPTY_BODY.method,
      path: VECTOR_POST_EMPTY_BODY.path,
      query: VECTOR_POST_EMPTY_BODY.query,
      body: VECTOR_POST_EMPTY_BODY.body,
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe(VECTOR_POST_EMPTY_BODY.signature);
    expect(signed.authorization).toBe(VECTOR_POST_EMPTY_BODY.authorization);
  });

  it("pins get_query_signing verbatim with RFC 3986 sorting", async () => {
    expect(rfc3986Encode("a!b'c(d)e*f")).toBe("a%21b%27c%28d%29e%2Af");

    const canonical = canonicalizeQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonical).toBe(VECTOR_GET_QUERY.query);

    const fromSearchParams = canonicalizeQuery(
      new URLSearchParams([
        ["status", "paid_over"],
        ["project_id", "prj/a"],
        ["limit", "50"],
        ["status", "paid"],
      ]),
    );
    expect(fromSearchParams).toBe(VECTOR_GET_QUERY.query);

    const signed = await signRequest({
      apiKey: VECTOR_GET_QUERY.apiKey,
      apiSecret: VECTOR_GET_QUERY.apiSecret,
      timestamp: VECTOR_GET_QUERY.timestamp,
      method: VECTOR_GET_QUERY.method,
      path: VECTOR_GET_QUERY.path,
      query: canonical,
      body: VECTOR_GET_QUERY.body,
    });

    expect(signed.signature).toBe(VECTOR_GET_QUERY.signature);
    expect(signed.authorization).toBe(`HMAC-SHA256 pk_test_key:${VECTOR_GET_QUERY.signature}`);
  });

  it("rejects header injection, empty query keys, raw query spaces, and leading-zero timestamps", async () => {
    expect(() => canonicalizeQuery({ "": "value" })).toThrow(TypeError);
    expect(() => canonicalizeQuery(new URLSearchParams([["", "value"]]))).toThrow(TypeError);

    await expect(
      signRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test",
        timestamp: "01700000000",
        method: "GET",
        path: "/v1/time",
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      signRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test",
        timestamp: "1700000000",
        method: "GET",
        path: "/v1/invoices",
        query: "?limit=50 status=paid",
      }),
    ).rejects.toThrow(TypeError);

    for (const badKey of ["pk_test\r\nX: 1", "pk_test:colon", "pk test", ""]) {
      await expect(
        signRequest({
          apiKey: badKey,
          apiSecret: "sk_test",
          timestamp: 1700000000,
          method: "GET",
          path: "/v1/time",
        }),
      ).rejects.toThrow(TypeError);
    }

    for (const badPath of ["v1/time", "/v1/time?a=1", "/v1/time#frag", "/v1/time\r\n", "/v1/invoices/.", "/v1/invoices/..", "/v1/invoices/../balances"]) {
      await expect(
        signRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test",
          timestamp: 1700000000,
          method: "GET",
          path: badPath,
        }),
      ).rejects.toThrow(TypeError);
    }

    // R10-A4-10: encodePathSegment rejects '.', '..', empty, whitespace, and control chars while preserving a/b -> a%2Fb
    expect(encodePathSegment("a/b")).toBe("a%2Fb");
    expect(encodePathSegment("inv_123")).toBe("inv_123");
    for (const badSeg of ["", "   ", ".", "..", "inv 1", "inv\n1", "inv\r\n1"]) {
      expect(() => encodePathSegment(badSeg), JSON.stringify(badSeg)).toThrow(TypeError);
    }
  });
});

describe("Paymos webhook signature verification conformance vectors (contract.json)", () => {
  it("pins dual-v1 webhook vector verbatim", async () => {
    expect(
      await signWebhookPayload(
        VECTOR_WEBHOOK.secret,
        VECTOR_WEBHOOK.timestamp,
        VECTOR_WEBHOOK.rawBody,
      ),
    ).toBe(VECTOR_WEBHOOK.signature);

    const result = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
      toleranceSeconds: VECTOR_WEBHOOK.toleranceSeconds,
    });

    expect(result).toEqual({
      valid: true,
      timestamp: VECTOR_WEBHOOK.timestamp,
      matchedSignature: VECTOR_WEBHOOK.signature,
      matchedIndex: 1,
      signatureCount: 2,
      skewSeconds: 0,
    });
  });

  it("pins ALL 16 TON raw, friendly, v1, and v2 webhook vectors verbatim", async () => {
    expect(TON_WEBHOOK_VECTORS).toHaveLength(16);
    for (const vector of TON_WEBHOOK_VECTORS) {
      const result = await verifyWebhookSignature({
        secret: TON_WEBHOOK_SECRET,
        signatureHeader: vector.header,
        rawBody: vector.rawBody,
        nowSeconds: TON_WEBHOOK_NOW,
      });
      expect(result.valid, `TON vector ${vector.name} must verify`).toBe(true);
      const parsed = JSON.parse(vector.rawBody) as {
        event_id: string;
        event_type: string;
        version: number;
        data: Record<string, unknown>;
      };
      expect(parsed.event_id).toBe(vector.eventId);
      expect(parsed.event_type).toBe(vector.eventType);
      expect(parsed.version).toBe(vector.version);
      expect(readPath(parsed.data, vector.expectPath)).toBe(vector.expectValue);
    }
  });

  it("verifies dual-v1 secret rotation headers and uppercase hex / binary raw bodies", async () => {
    const header = await buildWebhookSignatureHeader({
      secret: "whsec_primary_old",
      secondarySecret: "whsec_secondary_new",
      timestamp: 1700000000,
      rawBody: VECTOR_WEBHOOK.rawBody,
    });

    const oldResult = await verifyWebhookSignature({
      secret: "whsec_primary_old",
      signatureHeader: header,
      rawBody: new TextEncoder().encode(VECTOR_WEBHOOK.rawBody),
      nowSeconds: 1700000300,
      toleranceSeconds: 300,
    });
    expect(oldResult.valid).toBe(true);

    const newResult = await verifyWebhookSignature({
      secret: "whsec_secondary_new",
      signatureHeader: header.toUpperCase().replace("T=", "t=").replaceAll("V1=", "v1="),
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: 1700000000,
    });
    expect(newResult.valid).toBe(true);
  });

  it("fails closed on tampered body, replay window skew, duplicate/leading-zero t=, malformed v1=, and empty secret", async () => {
    expect(
      await verifyWebhookSignature({
        secret: "   ",
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody,
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
    ).toMatchObject({ valid: false, reason: "empty_secret" });

    expect(
      await verifyWebhookSignature({
        secret: VECTOR_WEBHOOK.secret,
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody.replace("inv_123", "inv_999"),
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
    ).toMatchObject({ valid: false, reason: "signature_mismatch" });

    expect(
      await verifyWebhookSignature({
        secret: VECTOR_WEBHOOK.secret,
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody,
        nowSeconds: VECTOR_WEBHOOK.now + 301,
        toleranceSeconds: 300,
      }),
    ).toMatchObject({ valid: false, reason: "timestamp_skew" });

    expect(
      await verifyWebhookSignature({
        secret: VECTOR_WEBHOOK.secret,
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody,
        nowSeconds: VECTOR_WEBHOOK.now - 301,
        toleranceSeconds: 300,
      }),
    ).toMatchObject({ valid: false, reason: "timestamp_skew" });

    expect(
      await verifyWebhookSignature({
        secret: VECTOR_WEBHOOK.secret,
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody,
        nowSeconds: VECTOR_WEBHOOK.now,
        toleranceSeconds: -1,
      }),
    ).toMatchObject({ valid: false, reason: "invalid_tolerance" });

    expect(
      await verifyWebhookSignature({
        secret: VECTOR_WEBHOOK.secret,
        signatureHeader: VECTOR_WEBHOOK.header,
        rawBody: VECTOR_WEBHOOK.rawBody,
        nowSeconds: Number.NaN,
      }),
    ).toMatchObject({ valid: false, reason: "invalid_timestamp" });

    const malformedHeaders = [
      "",
      "t=1700000000",
      `t=01700000000,v1=${VECTOR_WEBHOOK.signature}`,
      `t=1700000000,t=1700000000,v1=${VECTOR_WEBHOOK.signature}`,
      `t=1700000000.5,v1=${VECTOR_WEBHOOK.signature}`,
      `t=-1700000000,v1=${VECTOR_WEBHOOK.signature}`,
      `t=abc,v1=${VECTOR_WEBHOOK.signature}`,
      `t=1700000000,v1=nothex,v1=${VECTOR_WEBHOOK.signature}`,
      `t=1700000000,v1=${"a".repeat(63)}`,
      `t=1700000000,v1=${"a".repeat(65)}`,
      "t=1700000000,garbage",
    ];
    for (const badHeader of malformedHeaders) {
      expect(parseWebhookSignatureHeader(badHeader), badHeader).toBeNull();
      expect(
        await verifyWebhookSignature({
          secret: VECTOR_WEBHOOK.secret,
          signatureHeader: badHeader,
          rawBody: VECTOR_WEBHOOK.rawBody,
          nowSeconds: VECTOR_WEBHOOK.now,
        }),
      ).toMatchObject({ valid: false, reason: "malformed_header" });
    }

    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });
});

describe("Strict HTTPS proxy URL, allowedOrigins, and anti-SSRF validation", () => {
  it("accepts valid public HTTPS proxy URLs and normalizes trailing slash", () => {
    expect(validateProxyUrl("https://shop.example.com/api/paymos/checkout/")).toEqual({
      valid: true,
      normalizedUrl: "https://shop.example.com/api/paymos/checkout",
    });
    expect(validateProxyUrl("https://pay.merchant.io:8443/v1/checkout")).toEqual({
      valid: true,
      normalizedUrl: "https://pay.merchant.io:8443/v1/checkout",
    });
    expect(isValidPaymosBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidPaymosBaseUrl("https://api.paymos.io/v1")).toBe(false);
  });

  it("rejects http://, credentials, query/fragments, traversal, loopback, private/metadata IPs, and expanded internal hostnames", () => {
    const blockedUrls = [
      "",
      "http://shop.example.com/api/paymos",
      "javascript:alert(1)",
      "data:text/html,hi",
      "https://user:pass@shop.example.com/api/paymos",
      "https://user@shop.example.com/api/paymos",
      "https://shop.example.com/api/paymos?token=1",
      "https://shop.example.com/api/paymos#frag",
      "https://shop.example.com/api/../admin",
      "https://shop.example.com/api/%2e%2e/admin",
      "https://localhost/api/paymos",
      "https://localhost:3000/api/paymos",
      "https://sub.localhost/api/paymos",
      "https://127.0.0.1/api/paymos",
      "https://127.0.0.2:8443/api/paymos",
      "https://[::1]/api/paymos",
      "https://[::ffff:127.0.0.1]/api/paymos",
      "https://[::ffff:169.254.169.254]/latest",
      "https://169.254.169.254/latest/meta-data",
      "https://10.0.0.1/api/paymos",
      "https://172.16.0.1/api/paymos",
      "https://192.168.1.10/api/paymos",
      "https://100.64.0.1/api/paymos",
      "https://0.0.0.0/api/paymos",
      "https://224.0.0.1/api/paymos",
      "https://0x7f000001/api/paymos",
      "https://2130706433/api/paymos",
      "https://0177.0.0.1/api/paymos",
      "https://[fe80::1]/api/paymos",
      "https://[fc00::1]/api/paymos",
      "https://[2001:db8::1]/api/paymos",
      "https://metadata/computeMetadata",
      "https://metadata.goog/computeMetadata",
      "https://internal.metadata.goog/v1",
      "https://home.arpa/api",
      "https://box.home.arpa/api",
      "https://nas.lan/api",
      "https://sso.corp/api",
      "https://portal.intranet/api",
      "https://paymos.default.svc/api",
      "https://api.internal/paymos",
      "https://printer.local/paymos",
      "https://shop.example.com./api/paymos",
    ];

    for (const url of blockedUrls) {
      const result = validateProxyUrl(url, { environment: "production" });
      expect(result.valid, `URL must be rejected: ${url}`).toBe(false);
    }
  });

  it("validates CORS allowedOrigins strictly (rejecting '*', trailing slashes, and non-HTTPS unless loopback allowInsecureHttp)", () => {
    expect(validateAllowedOrigin("https://plugins-cdn.datocms.com")).toBe(
      "https://plugins-cdn.datocms.com",
    );
    expect(() => validateAllowedOrigin("*")).toThrow(TypeError);
    expect(() => validateAllowedOrigin("https://*.datocms.com")).toThrow(TypeError);
    expect(() => validateAllowedOrigin("https://plugins-cdn.datocms.com/")).toThrow(TypeError);
    expect(() => validateAllowedOrigin("https://plugins-cdn.datocms.com/path")).toThrow(TypeError);
    expect(() => validateAllowedOrigin("http://shop.example.com")).toThrow(TypeError);
    expect(() => validateAllowedOrigin("http://localhost:3000")).toThrow(TypeError);
    expect(validateAllowedOrigin("http://localhost:3000", { allowInsecureHttp: true })).toBe(
      "http://localhost:3000",
    );
    expect(validateAllowedOrigin("http://127.0.0.1:5173", { allowInsecureHttp: true })).toBe(
      "http://127.0.0.1:5173",
    );
    expect(() =>
      validateAllowedOrigin("http://shop.example.com", { allowInsecureHttp: true }),
    ).toThrow(TypeError);
  });

  it("permits HTTPS localhost ONLY in sandbox when allowLocalhostInSandbox is true, still blocking metadata & http://", () => {
    expect(
      validateProxyUrl("https://localhost:8443/api/paymos", {
        environment: "sandbox",
        allowLocalhostInSandbox: true,
      }),
    ).toEqual({
      valid: true,
      normalizedUrl: "https://localhost:8443/api/paymos",
    });

    expect(
      validateProxyUrl("http://localhost:8443/api/paymos", {
        environment: "sandbox",
        allowLocalhostInSandbox: true,
      }).valid,
    ).toBe(false);

    expect(
      validateProxyUrl("https://169.254.169.254/latest", {
        environment: "sandbox",
        allowLocalhostInSandbox: true,
      }).valid,
    ).toBe(false);

    expect(
      validateProxyUrl("https://localhost:8443/api/paymos", {
        environment: "production",
        allowLocalhostInSandbox: true,
      }).valid,
    ).toBe(false);
  });

  it("pins Paymos checkout links strictly to pay.paymos.io / checkout.paymos.io", () => {
    expect(isValidPaymosCheckoutUrl("https://pay.paymos.io/i/inv_123")).toBe(true);
    expect(isValidPaymosCheckoutUrl("https://checkout.paymos.io/i/inv_123")).toBe(true);
    expect(isValidPaymosCheckoutUrl("http://pay.paymos.io/i/inv_123")).toBe(false);
    expect(isValidPaymosCheckoutUrl("https://evil.example.com/i/inv_123")).toBe(false);
    expect(isValidPaymosCheckoutUrl("javascript:alert(1)")).toBe(false);
    expect(isValidPaymosCheckoutUrl("https://user@pay.paymos.io/i/inv_123")).toBe(false);
    expect(isValidPaymosCheckoutUrl("https://pay.paymos.io/i/../admin")).toBe(false);
  });
});

describe("Payment block, external_order_id, error redaction, and secret rejection", () => {
  it("validates positive decimal amounts, fiat/crypto rules, wgt_ prefix rejection, and deposit-only NEAR/SUI warnings", () => {
    expect(isValidDecimalAmount("49.00")).toBe(true);
    expect(isValidDecimalAmount("0.000001")).toBe(true);
    expect(isValidDecimalAmount("0")).toBe(false);
    expect(isValidDecimalAmount("0.00")).toBe(false);
    expect(isValidDecimalAmount("-10.00")).toBe(false);
    expect(isValidDecimalAmount("1e5")).toBe(false);

    expect(validateExternalOrderId("a".repeat(128))).toBe("a".repeat(128));
    expect(() => validateExternalOrderId("a".repeat(129))).toThrow(TypeError);
    expect(() => validateExternalOrderId("wgt_reserved")).toThrow(TypeError);
    expect(() => validateExternalOrderId("WGT_RESERVED")).toThrow(TypeError);

    // Valid fiat block
    const fiatBlock = validatePaymentBlock({
      enabled: true,
      pricingMode: "fiat",
      amount: "47.00",
      currency: "usd",
      customerFeePercent: 100,
      productTitle: "Studio Pro",
      description: "One-month access",
    });
    expect(fiatBlock.valid).toBe(true);
    expect(fiatBlock.normalized?.currency).toBe("USD");
    expect(fiatBlock.normalized?.network).toBeUndefined();

    // Rejects wgt_ prefix, empty fee string, and unsupported fiat code
    const invalidExtras = validatePaymentBlock({
      enabled: true,
      pricingMode: "fiat",
      amount: "47.00",
      currency: "BTC",
      customerFeePercent: "",
      externalOrderPrefix: "wgt_checkout",
    });
    expect(invalidExtras.valid).toBe(false);
    expect(invalidExtras.errors.currency).toBeDefined();
    expect(invalidExtras.errors.customerFeePercent).toBeDefined();
    expect(invalidExtras.errors.externalOrderPrefix).toBeDefined();

    // Valid crypto XAUT block with deposit-only NEAR emits warning without blocking
    const nearBlock = validatePaymentBlock({
      enabled: true,
      pricingMode: "crypto",
      amount: "1.25",
      currency: "XAUT",
      network: "NEAR",
      customerFeePercent: 50,
    });
    expect(nearBlock.valid).toBe(true);
    expect(nearBlock.warnings).toHaveLength(1);
    expect(nearBlock.warnings[0]).toContain("deposit-only");

    // SUI also emits deposit-only warning
    const suiBlock = validatePaymentBlock({
      enabled: true,
      pricingMode: "crypto",
      amount: "100.00",
      currency: "USDC",
      network: "SUI",
      customerFeePercent: 0,
    });
    expect(suiBlock.valid).toBe(true);
    expect(suiBlock.warnings[0]).toContain("SUI");

    expect(parsePaymentBlockJson(JSON.stringify(fiatBlock.normalized))).toEqual(fiatBlock.normalized);
    expect(parsePaymentBlockJson("{not-json")).toBeNull();
  });

  it("refuses top-level, renamed, embedded, and nested secrets or payout keys in browser-visible plugin parameters", () => {
    const validParams = validatePluginParameters({
      environment: "production",
      proxyUrl: "https://shop.example.com/api/paymos/checkout",
      defaultCurrency: "USDT",
      defaultNetwork: "TRC20",
      webhookDisplayUrl: "https://shop.example.com/api/paymos/webhook",
      projectLabel: "Main Store",
    });
    expect(validParams.valid).toBe(true);

    const secretCases: Record<string, unknown>[] = [
      { apiSecret: "raw-secret" },
      { paymosApiSecret: "raw-secret" },
      { paymos_api_secret: "raw-secret" },
      { payoutKey: "key-value" },
      { webhookSigningSecret: "secret-value" },
      { projectLabel: "prefix_sk_live_abc123456" },
      { projectLabel: "my_whsec_live_leaked_secret" },
      { nested: { deep: { note: "token=rk_live_999" } } },
      { tags: ["ok", "embedded_sk_test_xyz"] },
    ];

    for (const extra of secretCases) {
      const checked = validatePluginParameters({
        environment: "production",
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        defaultCurrency: "USD",
        ...extra,
      });
      expect(checked.valid, JSON.stringify(extra)).toBe(false);
      expect(checked.errors.security, JSON.stringify(extra)).toBeDefined();
    }
  });

  it("redacts literal secrets, JSON-escaped secrets, Paymos prefixes, HMAC headers, and truncates long errors", () => {
    const rawSecret = 'sec"ret\\value';
    const raw = `Error with ${rawSecret} and ${JSON.stringify(rawSecret).slice(1, -1)} and pk_live_abc and rk_test_xyz and whsec_123 and Authorization: HMAC-SHA256 pk_live_abc:sig= ${"x".repeat(600)}`;
    const cleaned = sanitizeErrorMessage(raw, [rawSecret], 500);
    expect(cleaned.length).toBeLessThanOrEqual(500);
    expect(cleaned).not.toContain(rawSecret);
    expect(cleaned).not.toContain("pk_live_abc");
    expect(cleaned).not.toContain("rk_test_xyz");
    expect(cleaned).not.toContain("whsec_123");
    expect(cleaned).not.toContain("sig=");
  });
});
