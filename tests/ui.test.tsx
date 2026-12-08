// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type {
  RenderConfigScreenCtx,
  RenderFieldExtensionCtx,
  RenderItemFormSidebarPanelCtx,
} from "datocms-plugin-sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ConfigScreen } from "../src/entrypoints/ConfigScreen.js";
import {
  PaymentSidebarPanel,
  discoverRecordPaymentBlocks,
} from "../src/entrypoints/PaymentSidebarPanel.js";
import {
  PaymentWidgetField,
  getValueAtFieldPath,
} from "../src/entrypoints/PaymentWidgetField.js";
import {
  PAYMOS_FIELD_EXTENSION_ID,
  PAYMOS_SIDEBAR_PANEL_ID,
  createPaymosPluginConfig,
} from "../src/main.js";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function createBaseCtx(
  parameters: Record<string, unknown> = {},
  options: { canEditSchema?: boolean } = {},
) {
  return {
    mode: "renderConfigScreen",
    plugin: {
      id: "plugin-1",
      type: "plugin",
      attributes: {
        name: "Paymos Crypto Payments",
        parameters,
      },
    },
    currentRole: {
      id: "role-1",
      type: "role",
      meta: {
        final_permissions: {
          can_edit_schema: options.canEditSchema ?? true,
        },
      },
    },
    bodyPadding: [0, 0, 0, 0] as [number, number, number, number],
    theme: {
      primaryColor: "rgb(22, 82, 240)",
      accentColor: "rgb(22, 82, 240)",
      semiTransparentAccentColor: "rgba(22, 82, 240, 0.1)",
      lightColor: "rgb(240, 245, 255)",
      darkColor: "rgb(23, 32, 38)",
    },
    cssDesignTokens: {},
    colorScheme: "light" as const,
    rootFontSize: 16,
    updateHeight: vi.fn(),
    startAutoResizer: vi.fn(),
    stopAutoResizer: vi.fn(),
    isAutoResizerActive: true,
    updatePluginParameters: vi.fn(async () => {}),
    notice: vi.fn(async () => {}),
    alert: vi.fn(async () => {}),
  };
}

describe("DatoCMS plugin hook registration (src/main.tsx)", () => {
  it("registers config screen, keyed manual JSON field extension, and sidebar panel", () => {
    const renderedNodes: unknown[] = [];
    const hooks = createPaymosPluginConfig((node) => {
      renderedNodes.push(node);
    });

    const fieldExtensions = hooks.manualFieldExtensions?.(
      createBaseCtx() as unknown as Parameters<NonNullable<typeof hooks.manualFieldExtensions>>[0],
    );
    expect(fieldExtensions).toEqual([
      expect.objectContaining({
        id: PAYMOS_FIELD_EXTENSION_ID,
        type: "editor",
        fieldTypes: ["json"],
      }),
    ]);

    const sidebarPanels = hooks.itemFormSidebarPanels?.(
      { id: "model-1", type: "item_type", attributes: { api_key: "product" } } as unknown as Parameters<
        NonNullable<typeof hooks.itemFormSidebarPanels>
      >[0],
      createBaseCtx() as unknown as Parameters<NonNullable<typeof hooks.itemFormSidebarPanels>>[1],
    );
    expect(sidebarPanels).toEqual([
      expect.objectContaining({
        id: PAYMOS_SIDEBAR_PANEL_ID,
        label: "Paymos Crypto Payments",
      }),
    ]);

    hooks.renderConfigScreen?.(createBaseCtx() as unknown as RenderConfigScreenCtx);
    hooks.renderFieldExtension?.(PAYMOS_FIELD_EXTENSION_ID, {
      ...createBaseCtx(),
      item: { id: "rec-1" },
      fieldPath: "payment.en",
    } as unknown as RenderFieldExtensionCtx);
    hooks.renderItemFormSidebarPanel?.(PAYMOS_SIDEBAR_PANEL_ID, {
      ...createBaseCtx(),
      item: { id: "rec-1" },
      locale: "en",
    } as unknown as RenderItemFormSidebarPanelCtx);
    expect(renderedNodes).toHaveLength(3);
  });
});

describe("ConfigScreen UI", () => {
  it("explains server-side secrets, preserves non-common fiat codes, normalizes whitespace, and enforces can_edit_schema", async () => {
    const ctx = createBaseCtx({
      environment: "sandbox",
      proxyUrl: "",
      defaultCurrency: "MXN",
      webhookDisplayUrl: "   ",
      projectLabel: "   ",
    });

    const { unmount } = render(<ConfigScreen ctx={ctx as unknown as RenderConfigScreenCtx} />);

    // Security architecture callout rendered without internal source file paths
    expect(screen.getByText(/Keep API Secrets Server-Side/i)).toBeInTheDocument();
    expect(screen.queryByText(/src\/paymos\/server\.ts/i)).not.toBeInTheDocument();
    expect(screen.getByText(/XAUT — Gold-backed asset/i)).toBeInTheDocument();

    // Non-common valid fiat currency MXN is preserved in the dropdown
    expect(screen.getByLabelText(/Default Currency/i)).toHaveValue("MXN");

    // Rejects plain http:// proxy URL on submit
    const proxyInput = screen.getByLabelText(/Backend Checkout Proxy URL/i);
    fireEvent.change(proxyInput, { target: { value: "http://shop.example.com/api/paymos" } });
    fireEvent.click(screen.getByRole("button", { name: /Save Paymos settings/i }));

    expect(await screen.findByText(/must start with https:\/\//i)).toBeInTheDocument();
    expect(ctx.updatePluginParameters).not.toHaveBeenCalled();

    // Selecting NEAR displays deposit-only informational callout
    fireEvent.change(screen.getByLabelText(/Default Deposit Network/i), {
      target: { value: "NEAR" },
    });
    expect(screen.getByText(/Deposit-only network selected \(NEAR\)/i)).toBeInTheDocument();

    // Valid HTTPS URL saves cleanly and trims whitespace-only optional fields
    fireEvent.change(proxyInput, {
      target: { value: "https://shop.example.com/api/paymos/checkout" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Save Paymos settings/i }));

    await waitFor(() => {
      expect(ctx.updatePluginParameters).toHaveBeenCalledWith({
        environment: "sandbox",
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        defaultCurrency: "MXN",
        defaultNetwork: "NEAR",
      });
    });
    expect(screen.getByLabelText(/Webhook Endpoint Display URL/i)).toHaveValue("");
    expect(screen.getByLabelText(/Project Label/i)).toHaveValue("");
    expect(ctx.notice).toHaveBeenCalledWith("Paymos plugin configuration saved.");

    unmount();

    // Read-only mode when can_edit_schema === false
    const readOnlyCtx = createBaseCtx(
      {
        environment: "production",
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        defaultCurrency: "USD",
      },
      { canEditSchema: false },
    );
    render(<ConfigScreen ctx={readOnlyCtx as unknown as RenderConfigScreenCtx} />);
    expect(screen.getByText(/Read-only permissions/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Paymos settings/i })).toBeDisabled();
  });
});

describe("PaymentWidgetField UI", () => {
  it("starts empty fields disabled, preserves raw fee editing, resets cleanly on fieldPath switch, and aborts on unmount", async () => {
    // Prototype keys must be ignored safely
    expect(getValueAtFieldPath({ nested: { en: "ok" } }, "nested.en")).toBe("ok");
    expect(getValueAtFieldPath({}, "toString")).toBeUndefined();
    expect(getValueAtFieldPath({ nested: {} }, "nested.constructor")).toBeUndefined();

    const setFieldValue = vi.fn(async () => {});
    const emptyCtx = {
      ...createBaseCtx({
        environment: "sandbox",
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        defaultCurrency: "INR",
        defaultNetwork: "TRC20",
      }),
      disabled: false,
      fieldPath: "paymos_payment.en",
      field: { id: "f-1", type: "field", attributes: { api_key: "paymos_payment" } },
      item: { id: "rec-101" },
      itemType: { id: "model-1", attributes: { api_key: "product" } },
      formValues: {
        paymos_payment: {
          en: null,
          de: JSON.stringify({
            enabled: true,
            pricingMode: "crypto",
            amount: "120.00",
            currency: "USDT",
            network: "SUI",
            customerFeePercent: 50,
          }),
        },
      },
      locale: "en",
      setFieldValue,
    };

    const { rerender, unmount } = render(
      <PaymentWidgetField ctx={emptyCtx as unknown as RenderFieldExtensionCtx} />,
    );

    // Fresh empty JSON field starts unchecked (disabled) & preserves INR fiat option
    expect(screen.getByLabelText(/Enable Paymos checkout on this record/i)).not.toBeChecked();
    expect(screen.getByLabelText(/^Currency/i)).toHaveValue("INR");

    // Switching a fresh fiat block to crypto pricing applies pluginParams.defaultNetwork ("TRC20")
    fireEvent.click(screen.getByLabelText(/Crypto-priced/i));
    expect(screen.getByLabelText(/Deposit Network/i)).toHaveValue("TRC20");

    // Fee pass-through input allows raw editing without snapping empty to "0" or non-numeric to "-1"
    const feeInput = screen.getByLabelText(/Fee Pass-Through/i);
    fireEvent.change(feeInput, { target: { value: "" } });
    expect(feeInput).toHaveValue("");
    fireEvent.change(feeInput, { target: { value: "abc" } });
    expect(feeInput).toHaveValue("abc");
    fireEvent.blur(feeInput);
    expect(await screen.findByText(/integer between 0 and 100/i)).toBeInTheDocument();

    // Switching ctx.fieldPath to localized German field resets draft, fee, and errors cleanly
    const deCtx = {
      ...emptyCtx,
      fieldPath: "paymos_payment.de",
      locale: "de",
    };
    rerender(<PaymentWidgetField ctx={deCtx as unknown as RenderFieldExtensionCtx} />);

    expect(screen.getByLabelText(/Enable Paymos checkout on this record/i)).toBeChecked();
    expect(screen.getByLabelText(/^Amount/i)).toHaveValue("120.00");
    expect(screen.getByLabelText(/Fee Pass-Through/i)).toHaveValue("50");
    expect(screen.getByText(/SUI is deposit-only/i)).toBeInTheDocument();

    // Verify unmount aborts an in-flight preview request
    let capturedSignal: AbortSignal | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (_input, init) =>
        new Promise((_resolve, reject) => {
          capturedSignal = init?.signal ?? undefined;
          init?.signal?.addEventListener("abort", () => {
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    );

    fireEvent.click(screen.getByRole("button", { name: /Create checkout preview/i }));
    await waitFor(() => {
      expect(capturedSignal).toBeDefined();
    });
    expect(capturedSignal?.aborted).toBe(false);
    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });
});

describe("PaymentSidebarPanel UI", () => {
  it("discovers localized blocks safely, ignores prototype keys, and triggers invoice creation via proxy", async () => {
    const sampleBlock = {
      enabled: true,
      pricingMode: "crypto" as const,
      amount: "2.50",
      currency: "XAUT",
      network: "ERC20" as const,
      customerFeePercent: 100,
    };

    // Prototype locale keys must not be read
    expect(discoverRecordPaymentBlocks({ payment_config: {} }, "toString")).toHaveLength(0);

    const discovered = discoverRecordPaymentBlocks(
      {
        title: "Gold Bar Voucher",
        payment_config: { en: JSON.stringify(sampleBlock) },
      },
      "en",
    );
    expect(discovered).toHaveLength(1);
    expect(discovered[0]?.fieldKey).toBe("payment_config.en");

    const ctx = {
      ...createBaseCtx({
        environment: "production",
        proxyUrl: "https://shop.example.com/api/paymos/checkout",
        webhookDisplayUrl: "https://shop.example.com/api/paymos/webhook",
        projectLabel: "Gold Store",
      }),
      item: { id: "rec-gold-1" },
      itemType: { id: "model-2", attributes: { api_key: "voucher" } },
      formValues: {
        payment_config: { en: JSON.stringify(sampleBlock) },
      },
      locale: "en",
    };

    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          invoice_id: "inv_gold_1",
          status: "awaiting_client",
          is_test: false,
          payment_url: "https://pay.paymos.io/i/inv_gold_1",
          amount: "2.50",
          currency: "XAUT",
          network: "ERC20",
        }),
        { status: 201 },
      ),
    );

    render(<PaymentSidebarPanel ctx={ctx as unknown as RenderItemFormSidebarPanelCtx} />);

    expect(screen.getByText("Gold Store")).toBeInTheDocument();
    expect(screen.getByText(/2\.50 XAUT \(gold-backed\)/i)).toBeInTheDocument();
    expect(screen.getByText("https://shop.example.com/api/paymos/webhook")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Create checkout invoice/i }));

    const link = await screen.findByRole("link", { name: /Open Paymos checkout URL/i });
    expect(link).toHaveAttribute("href", "https://pay.paymos.io/i/inv_gold_1");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });
});
