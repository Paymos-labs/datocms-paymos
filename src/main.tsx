import { connect, type FullConnectParameters } from "datocms-plugin-sdk";
import "datocms-react-ui/styles.css";
import { StrictMode, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfigScreen } from "./entrypoints/ConfigScreen.js";
import { PaymentSidebarPanel } from "./entrypoints/PaymentSidebarPanel.js";
import { PaymentWidgetField } from "./entrypoints/PaymentWidgetField.js";
import "./styles.css";

export const PAYMOS_FIELD_EXTENSION_ID = "paymos_payment_widget" as const;
export const PAYMOS_SIDEBAR_PANEL_ID = "paymos_payment_sidebar" as const;

let activeRoot: Root | null = null;

export function renderIntoDom(element: ReactNode): void {
  const container = document.getElementById("root");
  if (!container) {
    return;
  }
  if (!activeRoot) {
    activeRoot = createRoot(container);
  }
  activeRoot.render(<StrictMode>{element}</StrictMode>);
}

/**
 * Builds the DatoCMS `connect()` hooks configuration for Paymos Crypto Payments.
 * Exported as a factory so unit tests can inspect and exercise all plugin hooks directly.
 */
export function createPaymosPluginConfig(
  renderFn: (node: ReactNode) => void = renderIntoDom,
): Partial<FullConnectParameters> {
  return {
    renderConfigScreen(ctx) {
      renderFn(<ConfigScreen ctx={ctx} />);
    },

    manualFieldExtensions() {
      return [
        {
          id: PAYMOS_FIELD_EXTENSION_ID,
          name: "Paymos Payment Widget",
          type: "editor",
          fieldTypes: ["json"],
          initialHeight: 540,
        },
      ];
    },

    renderFieldExtension(fieldExtensionId, ctx) {
      if (fieldExtensionId === PAYMOS_FIELD_EXTENSION_ID) {
        renderFn(
          <PaymentWidgetField
            key={`${ctx.item?.id ?? "new"}:${ctx.fieldPath}`}
            ctx={ctx}
          />,
        );
      }
    },

    itemFormSidebarPanels() {
      return [
        {
          id: PAYMOS_SIDEBAR_PANEL_ID,
          label: "Paymos Crypto Payments",
          startOpen: true,
          placement: ["after", "info"],
          initialHeight: 320,
        },
      ];
    },

    renderItemFormSidebarPanel(sidebarPaneId, ctx) {
      if (sidebarPaneId === PAYMOS_SIDEBAR_PANEL_ID) {
        renderFn(
          <PaymentSidebarPanel
            key={`${ctx.item?.id ?? "new"}:${ctx.locale}`}
            ctx={ctx}
          />,
        );
      }
    },
  };
}

if (typeof window !== "undefined" && typeof document !== "undefined" && !import.meta.env?.VITEST) {
  void connect(createPaymosPluginConfig(renderIntoDom));
}
