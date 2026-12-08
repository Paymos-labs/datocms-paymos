import type { RenderItemFormSidebarPanelCtx } from "datocms-plugin-sdk";
import { Button, Canvas } from "datocms-react-ui";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  PAYMOS_DASHBOARD_URL,
  getAssetCategoryLabel,
  isDepositOnlyNetwork,
  type PaymosEnvironment,
} from "../paymos/catalog.js";
import {
  parsePaymentBlockJson,
  parsePluginParameters,
  validateProxyUrl,
  type PaymentBlockConfig,
} from "../paymos/protocol.js";
import {
  PaymosProxyClientError,
  requestInvoiceViaProxy,
  type ProxyInvoiceResult,
} from "../paymos/proxyClient.js";

export interface PaymentSidebarPanelProps {
  ctx: RenderItemFormSidebarPanelCtx;
}

export interface DiscoveredPaymentBlock {
  readonly fieldKey: string;
  readonly block: PaymentBlockConfig;
}

/**
 * Finds all valid Paymos payment blocks present on the active DatoCMS record formValues
 * (supporting both top-level JSON fields and locale-keyed JSON fields).
 */
export function discoverRecordPaymentBlocks(
  formValues: Record<string, unknown>,
  activeLocale: string,
): DiscoveredPaymentBlock[] {
  const results: DiscoveredPaymentBlock[] = [];

  for (const [key, value] of Object.entries(formValues)) {
    const direct = parsePaymentBlockJson(value);
    if (direct) {
      results.push({ fieldKey: key, block: direct });
      continue;
    }

    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      const localized = value as Record<string, unknown>;
      if (Object.prototype.hasOwnProperty.call(localized, activeLocale)) {
        const localizedBlock = parsePaymentBlockJson(localized[activeLocale]);
        if (localizedBlock) {
          results.push({ fieldKey: `${key}.${activeLocale}`, block: localizedBlock });
        }
      }
    }
  }

  return results;
}

export function PaymentSidebarPanel({ ctx }: PaymentSidebarPanelProps) {
  const idPrefix = useId();
  const pluginParams = useMemo(
    () => parsePluginParameters(ctx.plugin.attributes.parameters),
    [ctx.plugin.attributes.parameters],
  );
  const discoveredBlocks = useMemo(
    () => discoverRecordPaymentBlocks(ctx.formValues, ctx.locale),
    [ctx.formValues, ctx.locale],
  );

  const [selectedFieldKey, setSelectedFieldKey] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [invoice, setInvoice] = useState<ProxyInvoiceResult | null>(null);

  const mountedRef = useRef(true);
  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortControllerRef.current?.abort();
    };
  }, []);

  // Cancel any in-flight request when switching record or locale
  useEffect(() => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    requestSeqRef.current += 1;
    setLoading(false);
    setErrorMessage(null);
    setInvoice(null);
  }, [ctx.item?.id, ctx.locale]);

  const activeEntry =
    discoveredBlocks.find((entry) => entry.fieldKey === selectedFieldKey) ??
    discoveredBlocks[0] ??
    null;

  const effectiveEnvironment: PaymosEnvironment =
    activeEntry?.block.environmentOverride &&
    activeEntry.block.environmentOverride !== "inherit"
      ? activeEntry.block.environmentOverride
      : (pluginParams.environment ?? "sandbox");

  const proxyCheck = useMemo(
    () =>
      validateProxyUrl(pluginParams.proxyUrl ?? "", {
        environment: effectiveEnvironment,
      }),
    [pluginParams.proxyUrl, effectiveEnvironment],
  );

  const handleCreateInvoice = async () => {
    setErrorMessage(null);
    setInvoice(null);

    if (!activeEntry) {
      setErrorMessage("No Paymos payment block found on this record.");
      return;
    }

    if (!activeEntry.block.enabled) {
      setErrorMessage("This payment block is currently disabled.");
      return;
    }

    if (!proxyCheck.valid) {
      setErrorMessage(
        "Configure a valid public HTTPS checkout proxy URL in Paymos plugin settings first.",
      );
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const seq = ++requestSeqRef.current;

    setLoading(true);
    try {
      const created = await requestInvoiceViaProxy({
        proxyUrl: proxyCheck.normalizedUrl,
        environment: effectiveEnvironment,
        block: activeEntry.block,
        recordId: ctx.item?.id,
        modelApiKey: ctx.itemType.attributes.api_key,
        signal: controller.signal,
      });
      if (!mountedRef.current || requestSeqRef.current !== seq) return;
      setInvoice(created);
      await ctx.notice(`Created Paymos invoice ${created.invoice_id}.`);
    } catch (error) {
      if (!mountedRef.current || requestSeqRef.current !== seq) return;
      if (error instanceof PaymosProxyClientError && error.code === "aborted") {
        return;
      }
      const message =
        error instanceof PaymosProxyClientError
          ? error.message
          : "Unable to create invoice through your HTTPS proxy.";
      setErrorMessage(message);
    } finally {
      if (mountedRef.current && requestSeqRef.current === seq) {
        setLoading(false);
        abortControllerRef.current = null;
      }
    }
  };

  return (
    <Canvas ctx={ctx}>
      <aside className="paymos-stack" aria-label="Paymos checkout inspector">
        <div className="paymos-header">
          <span className="paymos-title">
            {pluginParams.projectLabel ? pluginParams.projectLabel : "Paymos Checkout"}
          </span>
          <span
            className={`paymos-badge ${
              effectiveEnvironment === "production"
                ? "paymos-badge--production"
                : "paymos-badge--sandbox"
            }`}
          >
            {effectiveEnvironment === "production" ? "Production" : "Sandbox"}
          </span>
        </div>

        {discoveredBlocks.length > 1 ? (
          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-block-select`}>
              Payment Block Field
            </label>
            <select
              id={`${idPrefix}-block-select`}
              className="paymos-select"
              value={activeEntry?.fieldKey ?? ""}
              onChange={(event) => {
                abortControllerRef.current?.abort();
                abortControllerRef.current = null;
                requestSeqRef.current += 1;
                setLoading(false);
                setSelectedFieldKey(event.target.value);
                setInvoice(null);
                setErrorMessage(null);
              }}
            >
              {discoveredBlocks.map((entry) => (
                <option key={entry.fieldKey} value={entry.fieldKey}>
                  {entry.fieldKey} ({entry.block.amount} {entry.block.currency})
                </option>
              ))}
            </select>
          </div>
        ) : null}

        {activeEntry ? (
          <div className="paymos-card paymos-stack">
            <dl className="paymos-summary-list">
              <dt>Field</dt>
              <dd>{activeEntry.fieldKey}</dd>
              <dt>Status</dt>
              <dd>{activeEntry.block.enabled ? "Enabled" : "Disabled"}</dd>
              <dt>Amount</dt>
              <dd>
                {activeEntry.block.amount} {activeEntry.block.currency} (
                {getAssetCategoryLabel(activeEntry.block.currency)})
              </dd>
              <dt>Network</dt>
              <dd>
                {activeEntry.block.pricingMode === "fiat"
                  ? "Payer selects at checkout"
                  : activeEntry.block.network || "Payer selects at checkout"}
              </dd>
              <dt>Fee pass-through</dt>
              <dd>{activeEntry.block.customerFeePercent}% to payer</dd>
            </dl>

            {activeEntry.block.network && isDepositOnlyNetwork(activeEntry.block.network) ? (
              <div className="paymos-callout paymos-callout--warning" role="status">
                <strong>Deposit-only network ({activeEntry.block.network})</strong>
                Accepted for incoming deposits; payouts use the 11 withdrawal networks.
              </div>
            ) : null}

            <Button
              type="button"
              buttonType="primary"
              buttonSize="s"
              fullWidth
              disabled={loading || !activeEntry.block.enabled || !proxyCheck.valid}
              onClick={() => void handleCreateInvoice()}
            >
              {loading ? "Creating invoice…" : "Create checkout invoice"}
            </Button>
          </div>
        ) : (
          <div className="paymos-callout">
            <strong>No Paymos block on this record</strong>
            Add a JSON field with the <code className="paymos-code">Paymos Payment Widget</code>{" "}
            extension to attach crypto checkout settings to this model.
          </div>
        )}

        {!proxyCheck.valid ? (
          <div className="paymos-callout paymos-callout--warning" role="status">
            <strong>HTTPS Proxy Required</strong>
            Configure your backend checkout proxy URL in plugin settings. Paymos API secrets remain
            strictly on your server.
          </div>
        ) : (
          <dl className="paymos-summary-list">
            <dt>Proxy</dt>
            <dd>{proxyCheck.normalizedUrl}</dd>
            {pluginParams.webhookDisplayUrl ? (
              <>
                <dt>Webhook</dt>
                <dd>{pluginParams.webhookDisplayUrl}</dd>
              </>
            ) : null}
          </dl>
        )}

        {errorMessage ? (
          <div className="paymos-callout paymos-callout--error" role="alert">
            {errorMessage}
          </div>
        ) : null}

        {invoice ? (
          <div className="paymos-callout paymos-callout--success" role="status" aria-live="polite">
            <strong>Invoice ready: {invoice.invoice_id}</strong>
            <dl className="paymos-summary-list">
              <dt>Status</dt>
              <dd>{invoice.status}</dd>
              <dt>Amount</dt>
              <dd>
                {invoice.amount} {invoice.currency}
              </dd>
              <dt>Environment</dt>
              <dd>{invoice.is_test ? "Sandbox" : "Production"}</dd>
            </dl>
            <p style={{ marginBlock: "0.5rem 0" }}>
              <a
                className="paymos-link"
                href={invoice.payment_url}
                target="_blank"
                rel="noopener noreferrer"
              >
                Open Paymos checkout URL
              </a>
            </p>
          </div>
        ) : null}

        <div className="paymos-actions">
          <a
            className="paymos-link"
            href={PAYMOS_DASHBOARD_URL}
            target="_blank"
            rel="noopener noreferrer"
          >
            Open Paymos Dashboard
          </a>
        </div>
      </aside>
    </Canvas>
  );
}
