import type { RenderFieldExtensionCtx } from "datocms-plugin-sdk";
import { Button, Canvas } from "datocms-react-ui";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  PAYMOS_COMMON_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_NETWORK_METADATA,
  PAYMOS_STABLECOINS,
  PAYMOS_STANDARD_INCOMING_FEE_PERCENT,
  isAcceptedCryptoAsset,
  isDepositOnlyNetwork,
  isValidFiatCurrencyCode,
  type PaymosDepositNetwork,
  type PaymosEnvironment,
  type PaymosPricingMode,
} from "../paymos/catalog.js";
import {
  parsePaymentBlockJson,
  parsePluginParameters,
  validatePaymentBlock,
  validateProxyUrl,
  type PaymentBlockConfig,
} from "../paymos/protocol.js";
import {
  PaymosProxyClientError,
  requestInvoiceViaProxy,
  type ProxyInvoiceResult,
} from "../paymos/proxyClient.js";

export interface PaymentWidgetFieldProps {
  ctx: RenderFieldExtensionCtx;
}

export function getValueAtFieldPath(
  formValues: Record<string, unknown>,
  fieldPath: string,
): unknown {
  if (Object.prototype.hasOwnProperty.call(formValues, fieldPath)) {
    return formValues[fieldPath];
  }
  const segments = fieldPath.split(".");
  let current: unknown = formValues;
  for (const segment of segments) {
    if (
      current === null ||
      typeof current !== "object" ||
      !Object.prototype.hasOwnProperty.call(current, segment)
    ) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function buildInitialDraft(
  rawValue: unknown,
  pluginParams: ReturnType<typeof parsePluginParameters>,
): PaymentBlockConfig {
  const existing = parsePaymentBlockJson(rawValue);
  if (existing) {
    return existing;
  }
  const defaultCurrency = (pluginParams.defaultCurrency ?? "USD").trim().toUpperCase();
  const pricingMode: PaymosPricingMode = isAcceptedCryptoAsset(defaultCurrency) ? "crypto" : "fiat";
  return {
    enabled: false,
    pricingMode,
    amount: "25.00",
    currency: defaultCurrency,
    network: pricingMode === "crypto" ? (pluginParams.defaultNetwork ?? "") : "",
    customerFeePercent: 0,
    description: "",
    productTitle: "",
    externalOrderPrefix: "datocms",
    environmentOverride: "inherit",
  };
}

export function PaymentWidgetField({ ctx }: PaymentWidgetFieldProps) {
  const idPrefix = useId();
  const pluginParams = useMemo(
    () => parsePluginParameters(ctx.plugin.attributes.parameters),
    [ctx.plugin.attributes.parameters],
  );
  const currentRawValue = getValueAtFieldPath(ctx.formValues, ctx.fieldPath);
  const recordKey = `${ctx.item?.id ?? "new"}:${ctx.fieldPath}`;

  const [draft, setDraft] = useState<PaymentBlockConfig>(() =>
    buildInitialDraft(currentRawValue, pluginParams),
  );
  const [feeInput, setFeeInput] = useState<string>(() =>
    String(buildInitialDraft(currentRawValue, pluginParams).customerFeePercent),
  );
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewInvoice, setPreviewInvoice] = useState<ProxyInvoiceResult | null>(null);

  const mountedRef = useRef(true);
  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSeqRef = useRef(0);
  const lastRecordKeyRef = useRef(recordKey);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortControllerRef.current?.abort();
    };
  }, []);

  // Re-sync draft and cancel in-flight preview requests when switching record or localized fieldPath
  useEffect(() => {
    if (lastRecordKeyRef.current === recordKey) {
      return;
    }
    lastRecordKeyRef.current = recordKey;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    requestSeqRef.current += 1;

    const refreshed = buildInitialDraft(
      getValueAtFieldPath(ctx.formValues, ctx.fieldPath),
      pluginParams,
    );
    setDraft(refreshed);
    setFeeInput(String(refreshed.customerFeePercent));
    setTouched({});
    setPreviewLoading(false);
    setPreviewError(null);
    setPreviewInvoice(null);
  }, [recordKey, ctx.formValues, ctx.fieldPath, pluginParams]);

  const validation = useMemo(
    () =>
      validatePaymentBlock({
        ...draft,
        customerFeePercent: feeInput,
      }),
    [draft, feeInput],
  );

  const effectiveEnvironment: PaymosEnvironment =
    draft.environmentOverride && draft.environmentOverride !== "inherit"
      ? draft.environmentOverride
      : (pluginParams.environment ?? "sandbox");

  const proxyCheck = useMemo(
    () =>
      validateProxyUrl(pluginParams.proxyUrl ?? "", {
        environment: effectiveEnvironment,
      }),
    [pluginParams.proxyUrl, effectiveEnvironment],
  );

  const fiatOptions = useMemo(() => {
    const common: string[] = [...PAYMOS_COMMON_FIAT_CURRENCIES];
    const normalized = draft.currency.trim().toUpperCase();
    if (
      draft.pricingMode === "fiat" &&
      isValidFiatCurrencyCode(normalized) &&
      !common.includes(normalized)
    ) {
      return [...common, normalized];
    }
    return common;
  }, [draft.currency, draft.pricingMode]);

  const persistIfValid = (nextDraft: PaymentBlockConfig, nextFeeInput: string = feeInput) => {
    setDraft(nextDraft);
    const checked = validatePaymentBlock({
      ...nextDraft,
      customerFeePercent: nextFeeInput,
    });
    if (checked.valid && checked.normalized) {
      void ctx.setFieldValue(ctx.fieldPath, JSON.stringify(checked.normalized, null, 2));
    }
  };

  const handlePricingModeChange = (mode: PaymosPricingMode) => {
    const nextCurrency =
      mode === "crypto"
        ? isAcceptedCryptoAsset(draft.currency)
          ? draft.currency
          : "USDT"
        : isValidFiatCurrencyCode(draft.currency)
          ? draft.currency
          : "USD";

    const nextNetwork: PaymosDepositNetwork | "" =
      mode === "crypto" ? (draft.network || pluginParams.defaultNetwork || "") : "";

    persistIfValid({
      ...draft,
      pricingMode: mode,
      currency: nextCurrency,
      network: nextNetwork,
    });
  };

  const handleFeeInputChange = (rawValue: string) => {
    setFeeInput(rawValue);
    const checked = validatePaymentBlock({
      ...draft,
      customerFeePercent: rawValue,
    });
    if (checked.valid && checked.normalized) {
      setDraft(checked.normalized);
      void ctx.setFieldValue(ctx.fieldPath, JSON.stringify(checked.normalized, null, 2));
    }
  };

  const handlePreviewInvoice = async () => {
    setPreviewError(null);
    setPreviewInvoice(null);
    setTouched({ amount: true, currency: true, network: true, customerFeePercent: true });

    if (!validation.valid || !validation.normalized) {
      setPreviewError("Fix the validation errors above before creating a checkout preview.");
      return;
    }

    if (!validation.normalized.enabled) {
      setPreviewError("Enable this Paymos payment block before creating a checkout preview.");
      return;
    }

    if (!proxyCheck.valid) {
      setPreviewError(
        "Configure a valid HTTPS backend checkout proxy URL in Paymos plugin settings first.",
      );
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const seq = ++requestSeqRef.current;

    setPreviewLoading(true);
    try {
      const invoice = await requestInvoiceViaProxy({
        proxyUrl: proxyCheck.normalizedUrl,
        environment: effectiveEnvironment,
        block: validation.normalized,
        recordId: ctx.item?.id,
        modelApiKey: ctx.itemType.attributes.api_key,
        signal: controller.signal,
      });
      if (!mountedRef.current || requestSeqRef.current !== seq) return;
      setPreviewInvoice(invoice);
      await ctx.notice(`Created Paymos invoice ${invoice.invoice_id}.`);
    } catch (error) {
      if (!mountedRef.current || requestSeqRef.current !== seq) return;
      if (error instanceof PaymosProxyClientError && error.code === "aborted") {
        return;
      }
      const message =
        error instanceof PaymosProxyClientError
          ? error.message
          : "Unexpected error while requesting a Paymos invoice.";
      setPreviewError(message);
    } finally {
      if (mountedRef.current && requestSeqRef.current === seq) {
        setPreviewLoading(false);
        abortControllerRef.current = null;
      }
    }
  };

  const showDepositOnlyNotice =
    draft.pricingMode === "crypto" &&
    typeof draft.network === "string" &&
    draft.network !== "" &&
    isDepositOnlyNetwork(draft.network);

  return (
    <Canvas ctx={ctx}>
      <div className="paymos-stack paymos-card">
        <div className="paymos-header">
          <div>
            <h2 className="paymos-title">Paymos Payment Block</h2>
            <p className="paymos-subtitle">
              Standard incoming fee {PAYMOS_STANDARD_INCOMING_FEE_PERCENT.toFixed(1)}% · Unified
              merchant balance per asset
            </p>
          </div>
          <span
            className={`paymos-badge ${
              effectiveEnvironment === "production"
                ? "paymos-badge--production"
                : "paymos-badge--sandbox"
            }`}
          >
            {effectiveEnvironment === "production" ? "Live" : "Sandbox"}
          </span>
        </div>

        <label className="paymos-radio-option" htmlFor={`${idPrefix}-enabled`}>
          <input
            id={`${idPrefix}-enabled`}
            type="checkbox"
            checked={draft.enabled}
            disabled={ctx.disabled}
            onChange={(event) => persistIfValid({ ...draft, enabled: event.target.checked })}
          />
          <span>Enable Paymos checkout on this record</span>
        </label>

        <fieldset className="paymos-fieldset" disabled={ctx.disabled}>
          <legend>Pricing Mode</legend>
          <div className="paymos-radio-group">
            <label className="paymos-radio-option" htmlFor={`${idPrefix}-mode-fiat`}>
              <input
                id={`${idPrefix}-mode-fiat`}
                type="radio"
                name={`${idPrefix}-pricingMode`}
                value="fiat"
                checked={draft.pricingMode === "fiat"}
                onChange={() => handlePricingModeChange("fiat")}
              />
              <span>Fiat-priced (payer chooses asset &amp; network)</span>
            </label>
            <label className="paymos-radio-option" htmlFor={`${idPrefix}-mode-crypto`}>
              <input
                id={`${idPrefix}-mode-crypto`}
                type="radio"
                name={`${idPrefix}-pricingMode`}
                value="crypto"
                checked={draft.pricingMode === "crypto"}
                onChange={() => handlePricingModeChange("crypto")}
              />
              <span>Crypto-priced (4 stablecoins + gold-backed XAUT)</span>
            </label>
          </div>
        </fieldset>

        <div className="paymos-row">
          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-amount`}>
              Amount <span aria-hidden="true">*</span>
            </label>
            <input
              id={`${idPrefix}-amount`}
              name="amount"
              type="text"
              inputMode="decimal"
              className="paymos-input"
              required
              disabled={ctx.disabled}
              placeholder="49.00"
              value={draft.amount}
              aria-invalid={touched.amount && validation.errors.amount ? "true" : undefined}
              onBlur={() => setTouched((prev) => ({ ...prev, amount: true }))}
              onChange={(event) => persistIfValid({ ...draft, amount: event.target.value })}
            />
            {touched.amount && validation.errors.amount ? (
              <span className="paymos-error-text" role="alert">
                {validation.errors.amount}
              </span>
            ) : null}
          </div>

          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-currency`}>
              Currency <span aria-hidden="true">*</span>
            </label>
            <select
              id={`${idPrefix}-currency`}
              name="currency"
              className="paymos-select"
              disabled={ctx.disabled}
              value={draft.currency}
              onChange={(event) => persistIfValid({ ...draft, currency: event.target.value })}
            >
              {draft.pricingMode === "fiat" ? (
                fiatOptions.map((code) => (
                  <option key={code} value={code}>
                    {code}
                  </option>
                ))
              ) : (
                <>
                  <optgroup label="Stablecoins (4)">
                    {PAYMOS_STABLECOINS.map((code) => (
                      <option key={code} value={code}>
                        {code} — Stablecoin
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Gold-backed asset (1)">
                    {PAYMOS_GOLD_BACKED_ASSETS.map((code) => (
                      <option key={code} value={code}>
                        {code} — Gold-backed asset
                      </option>
                    ))}
                  </optgroup>
                </>
              )}
            </select>
            {validation.errors.currency ? (
              <span className="paymos-error-text" role="alert">
                {validation.errors.currency}
              </span>
            ) : null}
          </div>
        </div>

        {draft.pricingMode === "crypto" ? (
          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-network`}>
              Deposit Network (13 mainnet networks)
            </label>
            <span className="paymos-hint" id={`${idPrefix}-network-hint`}>
              Optional for crypto invoices; leave unselected to let the payer pick at checkout.
            </span>
            <select
              id={`${idPrefix}-network`}
              name="network"
              className="paymos-select"
              disabled={ctx.disabled}
              value={draft.network ?? ""}
              aria-describedby={`${idPrefix}-network-hint`}
              onChange={(event) =>
                persistIfValid({
                  ...draft,
                  network: event.target.value as PaymosDepositNetwork | "",
                })
              }
            >
              <option value="">Payer chooses network at checkout</option>
              {PAYMOS_NETWORK_METADATA.map((item) => (
                <option key={item.code} value={item.code}>
                  {item.label}
                </option>
              ))}
            </select>
            {validation.errors.network ? (
              <span className="paymos-error-text" role="alert">
                {validation.errors.network}
              </span>
            ) : null}
          </div>
        ) : (
          <p className="paymos-hint">
            Fiat-priced invoices omit <code className="paymos-code">network</code> on the wire so
            the payer selects any enabled stablecoin or gold-backed XAUT network on Paymos checkout.
          </p>
        )}

        {showDepositOnlyNotice ? (
          <div className="paymos-callout paymos-callout--warning" role="status">
            <strong>{draft.network} is deposit-only</strong>
            Incoming deposits are accepted on all 13 mainnet networks, including NEAR and Sui.
            Merchant withdrawals are routed over the 11 withdrawal networks.
          </div>
        ) : null}

        <div className="paymos-row">
          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-fee-pass`}>
              Fee Pass-Through to Payer (0–100%)
            </label>
            <span className="paymos-hint" id={`${idPrefix}-fee-hint`}>
              0% = merchant absorbs fee; 100% = payer covers processing fee.
            </span>
            <input
              id={`${idPrefix}-fee-pass`}
              name="customerFeePercent"
              type="text"
              inputMode="numeric"
              className="paymos-input"
              disabled={ctx.disabled}
              value={feeInput}
              aria-describedby={`${idPrefix}-fee-hint`}
              aria-invalid={
                touched.customerFeePercent && validation.errors.customerFeePercent
                  ? "true"
                  : undefined
              }
              onBlur={() => setTouched((prev) => ({ ...prev, customerFeePercent: true }))}
              onChange={(event) => handleFeeInputChange(event.target.value)}
            />
            {touched.customerFeePercent && validation.errors.customerFeePercent ? (
              <span className="paymos-error-text" role="alert">
                {validation.errors.customerFeePercent}
              </span>
            ) : null}
          </div>

          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-env-override`}>
              Environment Badge
            </label>
            <span className="paymos-hint" id={`${idPrefix}-env-override-hint`}>
              Inherit global plugin setting or tag this record explicitly.
            </span>
            <select
              id={`${idPrefix}-env-override`}
              name="environmentOverride"
              className="paymos-select"
              disabled={ctx.disabled}
              value={draft.environmentOverride ?? "inherit"}
              aria-describedby={`${idPrefix}-env-override-hint`}
              onChange={(event) =>
                persistIfValid({
                  ...draft,
                  environmentOverride: event.target.value as "inherit" | PaymosEnvironment,
                })
              }
            >
              <option value="inherit">
                Inherit global ({pluginParams.environment ?? "sandbox"})
              </option>
              <option value="sandbox">Sandbox</option>
              <option value="production">Production</option>
            </select>
          </div>
        </div>

        <div className="paymos-row">
          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-product-title`}>
              Product Title (optional)
            </label>
            <input
              id={`${idPrefix}-product-title`}
              name="productTitle"
              type="text"
              maxLength={120}
              className="paymos-input"
              disabled={ctx.disabled}
              placeholder="Pro Annual License"
              value={draft.productTitle ?? ""}
              onChange={(event) => persistIfValid({ ...draft, productTitle: event.target.value })}
            />
          </div>

          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-order-prefix`}>
              Order ID Prefix (optional)
            </label>
            <input
              id={`${idPrefix}-order-prefix`}
              name="externalOrderPrefix"
              type="text"
              maxLength={64}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              className="paymos-input"
              disabled={ctx.disabled}
              placeholder="datocms"
              value={draft.externalOrderPrefix ?? ""}
              aria-invalid={validation.errors.externalOrderPrefix ? "true" : undefined}
              onChange={(event) =>
                persistIfValid({ ...draft, externalOrderPrefix: event.target.value })
              }
            />
            {validation.errors.externalOrderPrefix ? (
              <span className="paymos-error-text" role="alert">
                {validation.errors.externalOrderPrefix}
              </span>
            ) : null}
          </div>
        </div>

        <div className="paymos-field">
          <label className="paymos-label" htmlFor={`${idPrefix}-description`}>
            Order Description (optional)
          </label>
          <textarea
            id={`${idPrefix}-description`}
            name="description"
            maxLength={240}
            className="paymos-textarea"
            disabled={ctx.disabled}
            placeholder="Shown on checkout line item when Product Title is set."
            value={draft.description ?? ""}
            onChange={(event) => persistIfValid({ ...draft, description: event.target.value })}
          />
          {validation.errors.description ? (
            <span className="paymos-error-text" role="alert">
              {validation.errors.description}
            </span>
          ) : null}
        </div>

        <div className="paymos-actions">
          <Button
            type="button"
            buttonType="primary"
            buttonSize="s"
            disabled={ctx.disabled || previewLoading || !draft.enabled}
            onClick={() => void handlePreviewInvoice()}
          >
            {previewLoading ? "Creating invoice…" : "Create checkout preview"}
          </Button>
          {!proxyCheck.valid ? (
            <span className="paymos-hint">
              Configure your HTTPS proxy URL in plugin settings to enable live preview.
            </span>
          ) : null}
        </div>

        {previewError ? (
          <div className="paymos-callout paymos-callout--error" role="alert">
            {previewError}
          </div>
        ) : null}

        {previewInvoice ? (
          <div className="paymos-callout paymos-callout--success" role="status" aria-live="polite">
            <strong>
              Invoice {previewInvoice.invoice_id} ({previewInvoice.status})
            </strong>
            <dl className="paymos-summary-list">
              <dt>Amount</dt>
              <dd>
                {previewInvoice.amount} {previewInvoice.currency}
              </dd>
              <dt>Mode</dt>
              <dd>{previewInvoice.is_test ? "Sandbox" : "Production"}</dd>
              <dt>Checkout</dt>
              <dd>
                <a
                  className="paymos-link"
                  href={previewInvoice.payment_url}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Open Paymos checkout
                </a>
              </dd>
            </dl>
          </div>
        ) : null}
      </div>
    </Canvas>
  );
}
