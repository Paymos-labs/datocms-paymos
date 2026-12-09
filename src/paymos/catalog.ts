/**
 * Canonical Paymos product catalog constants.
 *
 * Paymos is a custodial crypto payment gateway accepting:
 * - 4 stablecoins: USDT, USDC, USD1, DAI
 * - 1 gold-backed asset: XAUT
 * across 13 mainnet deposit networks (11 withdrawal networks; NEAR and SUI are deposit-only).
 */

export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;
export const PAYMOS_DASHBOARD_URL = "https://app.paymos.io" as const;
export const PAYMOS_DOCS_URL = "https://paymos.io/docs/overview" as const;
export const PAYMOS_USER_AGENT = "paymos-datocms/1.0.1" as const;

export const PAYMOS_CHECKOUT_ALLOWED_HOSTS = [
  "pay.paymos.io",
  "checkout.paymos.io",
] as const;

/** Accepted stablecoins (4). Gold-backed assets are listed separately below. */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Accepted gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/** All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

/** All 13 mainnet networks supported for deposits. */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "PLASMA",
  "SUI",
] as const;

/** All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

/** Deposit-only mainnet networks (cannot be used for withdrawals). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

/** All 45 fiat invoicing currencies supported by Paymos. */
export const PAYMOS_FIAT_CURRENCIES = [
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "JPY",
  "CNY",
  "KRW",
  "INR",
  "THB",
  "TRY",
  "ILS",
  "BRL",
  "RUB",
  "UAH",
  "GEL",
  "PLN",
  "CZK",
  "HUF",
  "NGN",
  "ZAR",
  "PHP",
  "VND",
  "PKR",
  "BDT",
  "LKR",
  "MMK",
  "SAR",
  "TWD",
  "CAD",
  "AUD",
  "NZD",
  "DKK",
  "SEK",
  "NOK",
  "HKD",
  "IDR",
  "MYR",
  "SGD",
  "MXN",
  "ARS",
  "CLP",
  "AED",
  "BHD",
  "BMD",
  "KWD",
] as const;

/** Common fiat invoicing currencies prioritized in the DatoCMS picker. */
export const PAYMOS_COMMON_FIAT_CURRENCIES = [
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "CAD",
  "AUD",
  "JPY",
  "SGD",
  "AED",
  "BRL",
  "TRY",
  "PLN",
] as const;

export const PAYMOS_SUPPORTED_FIAT_CURRENCY_COUNT = PAYMOS_FIAT_CURRENCIES.length;

export const PAYMOS_STANDARD_INCOMING_FEE_PERCENT = 1.0 as const;
export const PAYMOS_MIN_CUSTOMER_FEE_PERCENT = 0 as const;
export const PAYMOS_MAX_CUSTOMER_FEE_PERCENT = 100 as const;

export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

export type PaymosEnvironment = "sandbox" | "production";
export type PaymosPricingMode = "fiat" | "crypto";
export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = (typeof PAYMOS_FIAT_CURRENCIES)[number];
export type PaymosCommonFiatCurrency = (typeof PAYMOS_COMMON_FIAT_CURRENCIES)[number];
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {});

export interface PaymosNetworkInfo {
  readonly code: PaymosDepositNetwork;
  readonly label: string;
  readonly depositOnly: boolean;
}

export const PAYMOS_NETWORK_METADATA: readonly PaymosNetworkInfo[] = [
  { code: "TRC20", label: "TRON (TRC20)", depositOnly: false },
  { code: "ERC20", label: "Ethereum (ERC20)", depositOnly: false },
  { code: "BEP20", label: "BNB Smart Chain (BEP20)", depositOnly: false },
  { code: "POLYGON", label: "Polygon", depositOnly: false },
  { code: "ARBITRUM", label: "Arbitrum", depositOnly: false },
  { code: "OPTIMISM", label: "Optimism", depositOnly: false },
  { code: "BASE", label: "Base", depositOnly: false },
  { code: "TON", label: "TON", depositOnly: false },
  { code: "AVAX", label: "Avalanche C-Chain (AVAX)", depositOnly: false },
  { code: "SOL", label: "Solana (SOL)", depositOnly: false },
  { code: "PLASMA", label: "Plasma", depositOnly: false },
  { code: "NEAR", label: "NEAR (Deposit only)", depositOnly: true },
  { code: "SUI", label: "Sui (Deposit only)", depositOnly: true },
] as const;

const STABLECOIN_SET = new Set<string>(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET = new Set<string>(PAYMOS_GOLD_BACKED_ASSETS);
const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_ACCEPTED_ASSETS);
const FIAT_CURRENCY_SET = new Set<string>(PAYMOS_FIAT_CURRENCIES);
const DEPOSIT_NETWORK_SET = new Set<string>(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set<string>(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_SET = new Set<string>(PAYMOS_DEPOSIT_ONLY_NETWORKS);

export function isStablecoin(code: string): code is PaymosStablecoin {
  return typeof code === "string" && STABLECOIN_SET.has(code.trim().toUpperCase());
}

export function isGoldBackedAsset(code: string): code is PaymosGoldBackedAsset {
  return typeof code === "string" && GOLD_BACKED_SET.has(code.trim().toUpperCase());
}

export function isAcceptedCryptoAsset(code: string): code is PaymosAcceptedAsset {
  return typeof code === "string" && ACCEPTED_ASSET_SET.has(code.trim().toUpperCase());
}

export function isValidFiatCurrencyCode(code: string): code is PaymosFiatCurrency {
  if (typeof code !== "string") return false;
  return FIAT_CURRENCY_SET.has(code.trim().toUpperCase());
}

export function isDepositNetwork(code: string): code is PaymosDepositNetwork {
  return typeof code === "string" && DEPOSIT_NETWORK_SET.has(code.trim().toUpperCase());
}

export function isWithdrawalNetwork(code: string): code is PaymosWithdrawalNetwork {
  return typeof code === "string" && WITHDRAWAL_NETWORK_SET.has(code.trim().toUpperCase());
}

export function isDepositOnlyNetwork(code: string): code is PaymosDepositOnlyNetwork {
  return typeof code === "string" && DEPOSIT_ONLY_SET.has(code.trim().toUpperCase());
}

export function getAssetCategoryLabel(code: string): "stablecoin" | "gold-backed" | "fiat" | "unknown" {
  if (typeof code !== "string") return "unknown";
  const normalized = code.trim().toUpperCase();
  if (STABLECOIN_SET.has(normalized)) return "stablecoin";
  if (GOLD_BACKED_SET.has(normalized)) return "gold-backed";
  if (FIAT_CURRENCY_SET.has(normalized)) return "fiat";
  return "unknown";
}
