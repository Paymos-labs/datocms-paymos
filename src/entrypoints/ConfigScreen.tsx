import type { RenderConfigScreenCtx } from "datocms-plugin-sdk";
import { Button, Canvas } from "datocms-react-ui";
import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import {
  PAYMOS_API_BASE_URL,
  PAYMOS_COMMON_FIAT_CURRENCIES,
  PAYMOS_DOCS_URL,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_NETWORK_METADATA,
  PAYMOS_STABLECOINS,
  isDepositOnlyNetwork,
  isValidFiatCurrencyCode,
  type PaymosDepositNetwork,
  type PaymosEnvironment,
} from "../paymos/catalog.js";
import {
  parsePluginParameters,
  validatePluginParameters,
  validateProxyUrl,
} from "../paymos/protocol.js";

export interface ConfigScreenProps {
  ctx: RenderConfigScreenCtx;
}

function roleCanEditSchema(ctx: RenderConfigScreenCtx): boolean {
  const role = ctx.currentRole as
    | {
        meta?: { final_permissions?: { can_edit_schema?: boolean } };
        attributes?: { can_edit_schema?: boolean };
      }
    | undefined;
  if (role?.meta?.final_permissions?.can_edit_schema === false) {
    return false;
  }
  if (role?.attributes?.can_edit_schema === false) {
    return false;
  }
  return true;
}

export function ConfigScreen({ ctx }: ConfigScreenProps) {
  const initial = parsePluginParameters(ctx.plugin.attributes.parameters);
  const idPrefix = useId();
  const canEditSchema = roleCanEditSchema(ctx);

  const [environment, setEnvironment] = useState<PaymosEnvironment>(
    initial.environment ?? "sandbox",
  );
  const [proxyUrl, setProxyUrl] = useState<string>(initial.proxyUrl ?? "");
  const [defaultCurrency, setDefaultCurrency] = useState<string>(
    (initial.defaultCurrency ?? "USD").trim().toUpperCase(),
  );
  const [defaultNetwork, setDefaultNetwork] = useState<PaymosDepositNetwork | "">(
    initial.defaultNetwork ?? "",
  );
  const [webhookDisplayUrl, setWebhookDisplayUrl] = useState<string>(
    initial.webhookDisplayUrl ?? "",
  );
  const [projectLabel, setProjectLabel] = useState<string>(initial.projectLabel ?? "");

  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const mountedRef = useRef(true);
  const proxyUrlRef = useRef<HTMLInputElement>(null);
  const webhookUrlRef = useRef<HTMLInputElement>(null);
  const projectLabelRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const fiatOptions = useMemo(() => {
    const common: string[] = [...PAYMOS_COMMON_FIAT_CURRENCIES];
    const normalized = defaultCurrency.trim().toUpperCase();
    if (isValidFiatCurrencyCode(normalized) && !common.includes(normalized)) {
      return [...common, normalized];
    }
    return common;
  }, [defaultCurrency]);

  const handleProxyBlur = () => {
    if (proxyUrl.trim() === "") return;
    const result = validateProxyUrl(proxyUrl, { environment });
    setFieldErrors((prev) => {
      const next = { ...prev };
      if (!result.valid) {
        next.proxyUrl = result.message;
      } else {
        delete next.proxyUrl;
      }
      return next;
    });
  };

  const handleWebhookBlur = () => {
    if (webhookDisplayUrl.trim() === "") {
      setFieldErrors((prev) => {
        const next = { ...prev };
        delete next.webhookDisplayUrl;
        return next;
      });
      return;
    }
    const result = validateProxyUrl(webhookDisplayUrl, { environment: "production" });
    setFieldErrors((prev) => {
      const next = { ...prev };
      if (!result.valid) {
        next.webhookDisplayUrl = result.message;
      } else {
        delete next.webhookDisplayUrl;
      }
      return next;
    });
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canEditSchema) {
      return;
    }
    setStatusMessage(null);

    const validation = validatePluginParameters({
      environment,
      proxyUrl,
      defaultCurrency,
      defaultNetwork,
      webhookDisplayUrl,
      projectLabel,
    });

    if (!validation.valid || !validation.normalized) {
      setFieldErrors(validation.errors);
      if (validation.errors.proxyUrl) {
        proxyUrlRef.current?.focus();
      } else if (validation.errors.webhookDisplayUrl) {
        webhookUrlRef.current?.focus();
      } else if (validation.errors.projectLabel) {
        projectLabelRef.current?.focus();
      }
      return;
    }

    setFieldErrors({});
    setSaving(true);
    try {
      await ctx.updatePluginParameters(validation.normalized as unknown as Record<string, unknown>);
      if (!mountedRef.current) return;
      setProxyUrl(validation.normalized.proxyUrl);
      setWebhookDisplayUrl(validation.normalized.webhookDisplayUrl ?? "");
      setProjectLabel(validation.normalized.projectLabel ?? "");
      setStatusMessage("Paymos plugin configuration saved.");
      await ctx.notice("Paymos plugin configuration saved.");
    } catch {
      if (!mountedRef.current) return;
      setFieldErrors({
        root: "Unable to save plugin parameters. Check your DatoCMS permissions and try again.",
      });
      await ctx.alert("Unable to save Paymos plugin configuration.");
    } finally {
      if (mountedRef.current) {
        setSaving(false);
      }
    }
  };

  const showDepositOnlyWarning = defaultNetwork !== "" && isDepositOnlyNetwork(defaultNetwork);
  const controlsDisabled = !canEditSchema || saving;

  return (
    <Canvas ctx={ctx}>
      <main className="paymos-stack">
        <header className="paymos-header">
          <div>
            <h1 className="paymos-title">Paymos Crypto Payments</h1>
            <p className="paymos-subtitle">
              Accept 4 stablecoins (USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT) across 13
              mainnet deposit networks into a unified merchant balance per asset.
            </p>
          </div>
          <span
            className={`paymos-badge ${
              environment === "production"
                ? "paymos-badge--production"
                : "paymos-badge--sandbox"
            }`}
          >
            {environment === "production" ? "Production" : "Sandbox"}
          </span>
        </header>

        <section className="paymos-callout paymos-callout--security" aria-label="Security architecture">
          <strong>Security Architecture — Keep API Secrets Server-Side</strong>
          Never store raw Paymos <code className="paymos-code">api_secret</code>, payout keys, or
          webhook secrets in browser-visible DatoCMS plugin parameters. Deploy the companion server
          signing handler from{" "}
          <code className="paymos-code">datocms-plugin-paymos/server</code> on your backend or edge
          runtime to sign <code className="paymos-code">{PAYMOS_API_BASE_URL}</code> requests with
          HMAC-SHA256, and enter that HTTPS proxy URL below.
        </section>

        {!canEditSchema ? (
          <div className="paymos-callout paymos-callout--warning" role="status">
            <strong>Read-only permissions</strong>
            Your DatoCMS role does not have schema editing permission (
            <code className="paymos-code">can_edit_schema</code>) required to modify Paymos plugin
            settings.
          </div>
        ) : null}

        {fieldErrors.root || fieldErrors.security ? (
          <div className="paymos-callout paymos-callout--error" role="alert">
            {fieldErrors.security ?? fieldErrors.root}
          </div>
        ) : null}

        {statusMessage ? (
          <div className="paymos-callout paymos-callout--success" role="status" aria-live="polite">
            {statusMessage}
          </div>
        ) : null}

        <form className="paymos-stack" onSubmit={handleSubmit} noValidate>
          <fieldset className="paymos-fieldset" disabled={controlsDisabled}>
            <legend>Paymos Environment</legend>
            <p className="paymos-hint" id={`${idPrefix}-env-hint`}>
              Both Sandbox (<code className="paymos-code">pk_test_*</code>) and Production (
              <code className="paymos-code">pk_live_*</code>) use{" "}
              <code className="paymos-code">{PAYMOS_API_BASE_URL}</code> on your server proxy. This
              setting controls CMS editor badges and defaults.
            </p>
            <div className="paymos-radio-group" aria-describedby={`${idPrefix}-env-hint`}>
              <label className="paymos-radio-option" htmlFor={`${idPrefix}-env-sandbox`}>
                <input
                  id={`${idPrefix}-env-sandbox`}
                  type="radio"
                  name="environment"
                  value="sandbox"
                  checked={environment === "sandbox"}
                  onChange={() => setEnvironment("sandbox")}
                />
                <span>Sandbox (test invoices)</span>
              </label>
              <label className="paymos-radio-option" htmlFor={`${idPrefix}-env-production`}>
                <input
                  id={`${idPrefix}-env-production`}
                  type="radio"
                  name="environment"
                  value="production"
                  checked={environment === "production"}
                  onChange={() => setEnvironment("production")}
                />
                <span>Production (live mainnet)</span>
              </label>
            </div>
          </fieldset>

          <div className="paymos-field">
            <label className="paymos-label" htmlFor={`${idPrefix}-proxy-url`}>
              Backend Checkout Proxy URL <span aria-hidden="true">*</span>
            </label>
            <span className="paymos-hint" id={`${idPrefix}-proxy-hint`}>
              Public HTTPS endpoint on your server/edge proxy that signs{" "}
              <code className="paymos-code">POST /v1/invoices</code> server-side (e.g.{" "}
              <code className="paymos-code">https://shop.example.com/api/paymos/checkout</code>).
            </span>
            <input
              ref={proxyUrlRef}
              id={`${idPrefix}-proxy-url`}
              name="proxyUrl"
              type="url"
              className="paymos-input"
              required
              disabled={controlsDisabled}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="https://shop.example.com/api/paymos/checkout"
              value={proxyUrl}
              aria-describedby={
                fieldErrors.proxyUrl
                  ? `${idPrefix}-proxy-hint ${idPrefix}-proxy-error`
                  : `${idPrefix}-proxy-hint`
              }
              aria-invalid={fieldErrors.proxyUrl ? "true" : undefined}
              onBlur={handleProxyBlur}
              onChange={(event) => {
                setProxyUrl(event.target.value);
                if (fieldErrors.proxyUrl) {
                  setFieldErrors((prev) => {
                    const next = { ...prev };
                    delete next.proxyUrl;
                    return next;
                  });
                }
              }}
            />
            {fieldErrors.proxyUrl ? (
              <span className="paymos-error-text" id={`${idPrefix}-proxy-error`} role="alert">
                {fieldErrors.proxyUrl}
              </span>
            ) : null}
          </div>

          <div className="paymos-row">
            <div className="paymos-field">
              <label className="paymos-label" htmlFor={`${idPrefix}-currency`}>
                Default Currency <span aria-hidden="true">*</span>
              </label>
              <span className="paymos-hint" id={`${idPrefix}-currency-hint`}>
                Default currency for new payment blocks (45 fiat currencies, 4 stablecoins, or
                gold-backed XAUT).
              </span>
              <select
                id={`${idPrefix}-currency`}
                name="defaultCurrency"
                className="paymos-select"
                disabled={controlsDisabled}
                value={defaultCurrency}
                aria-describedby={`${idPrefix}-currency-hint`}
                onChange={(event) => setDefaultCurrency(event.target.value)}
              >
                <optgroup label="Fiat currencies (payer selects asset & network)">
                  {fiatOptions.map((code) => (
                    <option key={code} value={code}>
                      {code}
                    </option>
                  ))}
                </optgroup>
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
              </select>
              {fieldErrors.defaultCurrency ? (
                <span className="paymos-error-text" role="alert">
                  {fieldErrors.defaultCurrency}
                </span>
              ) : null}
            </div>

            <div className="paymos-field">
              <label className="paymos-label" htmlFor={`${idPrefix}-network`}>
                Default Deposit Network (optional)
              </label>
              <span className="paymos-hint" id={`${idPrefix}-network-hint`}>
                Applied to crypto-priced blocks. Leave blank to let payers pick among 13 mainnet
                deposit networks.
              </span>
              <select
                id={`${idPrefix}-network`}
                name="defaultNetwork"
                className="paymos-select"
                disabled={controlsDisabled}
                value={defaultNetwork}
                aria-describedby={`${idPrefix}-network-hint`}
                onChange={(event) =>
                  setDefaultNetwork(event.target.value as PaymosDepositNetwork | "")
                }
              >
                <option value="">Any network (payer chooses at checkout)</option>
                {PAYMOS_NETWORK_METADATA.map((item) => (
                  <option key={item.code} value={item.code}>
                    {item.label}
                  </option>
                ))}
              </select>
              {fieldErrors.defaultNetwork ? (
                <span className="paymos-error-text" role="alert">
                  {fieldErrors.defaultNetwork}
                </span>
              ) : null}
            </div>
          </div>

          {showDepositOnlyWarning ? (
            <div className="paymos-callout paymos-callout--warning" role="status">
              <strong>Deposit-only network selected ({defaultNetwork})</strong>
              NEAR and Sui are supported for incoming deposits across Paymos&apos;s 13 deposit
              networks, while withdrawals use the 11 supported withdrawal networks.
            </div>
          ) : null}

          <div className="paymos-row">
            <div className="paymos-field">
              <label className="paymos-label" htmlFor={`${idPrefix}-webhook-url`}>
                Webhook Endpoint Display URL (optional)
              </label>
              <span className="paymos-hint" id={`${idPrefix}-webhook-hint`}>
                Informational reference shown in the sidebar (verified server-side via{" "}
                <code className="paymos-code">X-Webhook-Signature</code>).
              </span>
              <input
                ref={webhookUrlRef}
                id={`${idPrefix}-webhook-url`}
                name="webhookDisplayUrl"
                type="url"
                className="paymos-input"
                disabled={controlsDisabled}
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="https://shop.example.com/api/paymos/webhook"
                value={webhookDisplayUrl}
                aria-describedby={
                  fieldErrors.webhookDisplayUrl
                    ? `${idPrefix}-webhook-hint ${idPrefix}-webhook-error`
                    : `${idPrefix}-webhook-hint`
                }
                aria-invalid={fieldErrors.webhookDisplayUrl ? "true" : undefined}
                onBlur={handleWebhookBlur}
                onChange={(event) => {
                  setWebhookDisplayUrl(event.target.value);
                  if (fieldErrors.webhookDisplayUrl) {
                    setFieldErrors((prev) => {
                      const next = { ...prev };
                      delete next.webhookDisplayUrl;
                      return next;
                    });
                  }
                }}
              />
              {fieldErrors.webhookDisplayUrl ? (
                <span className="paymos-error-text" id={`${idPrefix}-webhook-error`} role="alert">
                  {fieldErrors.webhookDisplayUrl}
                </span>
              ) : null}
            </div>

            <div className="paymos-field">
              <label className="paymos-label" htmlFor={`${idPrefix}-project-label`}>
                Project Label (optional)
              </label>
              <span className="paymos-hint" id={`${idPrefix}-project-hint`}>
                Optional friendly label shown to DatoCMS editors (never put API secrets here).
              </span>
              <input
                ref={projectLabelRef}
                id={`${idPrefix}-project-label`}
                name="projectLabel"
                type="text"
                className="paymos-input"
                disabled={controlsDisabled}
                maxLength={80}
                placeholder="Primary Storefront"
                value={projectLabel}
                aria-describedby={
                  fieldErrors.projectLabel
                    ? `${idPrefix}-project-hint ${idPrefix}-project-error`
                    : `${idPrefix}-project-hint`
                }
                aria-invalid={fieldErrors.projectLabel ? "true" : undefined}
                onChange={(event) => {
                  setProjectLabel(event.target.value);
                  if (fieldErrors.projectLabel) {
                    setFieldErrors((prev) => {
                      const next = { ...prev };
                      delete next.projectLabel;
                      return next;
                    });
                  }
                }}
              />
              {fieldErrors.projectLabel ? (
                <span className="paymos-error-text" id={`${idPrefix}-project-error`} role="alert">
                  {fieldErrors.projectLabel}
                </span>
              ) : null}
            </div>
          </div>

          <div className="paymos-actions">
            <Button type="submit" buttonType="primary" disabled={controlsDisabled}>
              {saving ? "Saving…" : "Save Paymos settings"}
            </Button>
            <a
              className="paymos-link"
              href={PAYMOS_DOCS_URL}
              target="_blank"
              rel="noopener noreferrer"
            >
              Paymos documentation
            </a>
          </div>
        </form>
      </main>
    </Canvas>
  );
}
