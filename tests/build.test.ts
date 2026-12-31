import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { PAYMOS_USER_AGENT } from "../src/paymos/catalog.js";

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function collectTextFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (
      entry === "node_modules" ||
      entry === "dist" ||
      entry === ".git" ||
      entry === "package-lock.json"
    ) {
      continue;
    }
    const full = join(dir, entry);
    const stats = statSync(full);
    if (stats.isDirectory()) {
      results.push(...collectTextFiles(full));
    } else if (/\.(?:ts|tsx|md|json|html|css|yml|yaml)$/.test(entry) || entry === "LICENSE") {
      results.push(full);
    }
  }
  return results;
}

function collectAllFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stats = statSync(full);
    if (stats.isDirectory()) {
      results.push(...collectAllFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe("DatoCMS Marketplace package integrity and factual compliance", () => {
  it("declares exact DatoCMS Marketplace metadata in package.json", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT_DIR, "package.json"), "utf8")) as {
      name: string;
      version: string;
      license: string;
      private: boolean;
      homepage: string;
      repository: { type: string; url: string };
      author: string;
      keywords: string[];
      files: string[];
      datoCmsPlugin: {
        title: string;
        coverImage: string;
        previewImage: string;
        entryPoint: string;
        permissions: string[];
      };
    };

    expect(pkg.name).toBe("datocms-plugin-paymos");
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(PAYMOS_USER_AGENT).toMatch(/^paymos-datocms\/\d+\.\d+\.\d+$/);
    expect(pkg.license).toBe("MIT");
    expect(pkg.private).toBe(false);
    expect(pkg.homepage).toBe("https://paymos.io/docs/overview");
    expect(pkg.repository).toEqual({
      type: "git",
      url: "https://github.com/Paymos-labs/datocms-paymos.git",
    });
    expect(pkg.author).toBe("Paymos Labs <support@paymos.io>");
    expect(pkg.keywords).toEqual(
      expect.arrayContaining([
        "datocms",
        "datocms-plugin",
        "payments",
        "crypto",
        "stablecoins",
        "usdt",
        "usdc",
        "paymos",
        "invoices",
        "webhooks",
      ]),
    );
    expect(pkg.datoCmsPlugin).toEqual({
      title: "Paymos Crypto Payments",
      coverImage: "docs/cover.png",
      previewImage: "docs/preview.png",
      entryPoint: "dist/index.html",
      permissions: [],
    });
    expect(pkg.files).toEqual([
      "dist",
      "docs/cover.png",
      "docs/preview.png",
      "README.md",
      "LICENSE",
    ]);
  });

  it("includes valid PNG cover and preview images under docs/", () => {
    for (const relPath of ["docs/cover.png", "docs/preview.png"]) {
      const fullPath = join(ROOT_DIR, relPath);
      expect(existsSync(fullPath), `${relPath} must exist`).toBe(true);
      const bytes = readFileSync(fullPath);
      expect(bytes.byteLength).toBeGreaterThan(1024);
      expect(bytes.subarray(0, 8).equals(PNG_MAGIC), `${relPath} must be valid PNG`).toBe(true);
    }
  });

  it("contains required DOFOLLOW documentation links and YouTube walkthroughs in README.md", () => {
    const readme = readFileSync(join(ROOT_DIR, "README.md"), "utf8");
    for (const expectedLink of [
      "https://paymos.io",
      "https://paymos.io/docs/overview",
      "https://paymos.io/docs/webhooks",
      "https://paymos.io/docs/supported-currencies",
      "https://paymos.io/pricing",
      "https://www.youtube.com/watch?v=SU3B0VGn7ng",
      "https://www.youtube.com/watch?v=aHQfHszuRBo",
      "https://www.youtube.com/watch?v=_zjv4i6DSo8",
    ]) {
      expect(readme).toContain(expectedLink);
    }
  });

  it("contains ZERO forbidden product claims and ZERO local filesystem paths across all package files", () => {
    const forbiddenPatterns: RegExp[] = [
      new RegExp(`\\b${["non", "custodial"].join("-")}\\b`, "i"),
      new RegExp(`\\b${["self", "custodial"].join("-")}\\b`, "i"),
      new RegExp(`\\b${["0%", "chargebacks"].join("\\s*")}\\b`, "i"),
      new RegExp(`\\b${["no", "kyc"].join("\\s+")}\\b`, "i"),
      new RegExp(`\\b${["mpc", "live"].join("\\s+")}\\b`, "i"),
      new RegExp(`\\b${["1", "click"].join("")}\\b`, "i"),
      new RegExp(`\\b${["one", "click"].join("")}\\b`, "i"),
      new RegExp(`\\b${["segre", "gated"].join("")}\\b`, "i"),
      new RegExp(`\\b${["0", "6%"].join("\\.")}`),
      new RegExp(`\\b${["0", "5%"].join("\\.")}`),
      new RegExp(`${["xa", "ut"].join("")}[^.\\n]{0,30}${["stable", "coin"].join("")}`, "i"),
      new RegExp(`${["Author", "ization"].join("")}[^\\n]{0,20}\\b${["Bea", "rer"].join("")}\\b`, "i"),
      /(?:^|[\s"'`(])[A-Za-z]:\\[A-Za-z0-9._-]/,
      /\/Users\/[A-Za-z0-9._-]+\//,
      /\/home\/[A-Za-z0-9._-]+\//,
    ];

    const files = collectTextFiles(ROOT_DIR);

    for (const file of files) {
      const content = readFileSync(file, "utf8");
      for (const pattern of forbiddenPatterns) {
        expect(pattern.test(content), `${file} matched forbidden pattern ${pattern}`).toBe(false);
      }
    }
  });

  it("produces a relative-path DatoCMS iframe bundle and map-free runnable server module", async () => {
    const distIndex = join(ROOT_DIR, "dist", "index.html");
    const distServerDir = join(ROOT_DIR, "dist", "server");

    expect(existsSync(distIndex), "dist/index.html must exist after build").toBe(true);
    for (const expectedFile of [
      "catalog.js",
      "catalog.d.ts",
      "protocol.js",
      "protocol.d.ts",
      "server.js",
      "server.d.ts",
    ]) {
      expect(existsSync(join(distServerDir, expectedFile)), `dist/server/${expectedFile} missing`).toBe(
        true,
      );
    }

    const allDistFiles = collectAllFiles(join(ROOT_DIR, "dist"));
    expect(allDistFiles.filter((f) => f.endsWith(".map"))).toEqual([]);

    const html = readFileSync(distIndex, "utf8");
    expect(html).toContain('lang="en"');
    expect(html).toContain("./assets/");
    expect(html).not.toMatch(/src="\/assets\//);
    expect(html).not.toMatch(/href="\/assets\//);

    const serverEntryUrl = pathToFileURL(join(ROOT_DIR, "dist", "server", "server.js")).href;
    const serverMod = (await import(/* @vite-ignore */ serverEntryUrl)) as Record<string, unknown>;
    expect(typeof serverMod.signRequest).toBe("function");
    expect(typeof serverMod.verifyWebhookSignature).toBe("function");
    expect(typeof serverMod.validateProxyUrl).toBe("function");
    expect(typeof serverMod.validatePaymentBlock).toBe("function");
    expect(typeof serverMod.createPaymosInvoiceProxyHandler).toBe("function");
    expect(typeof serverMod.createPaymosWebhookHandler).toBe("function");
  });
});
