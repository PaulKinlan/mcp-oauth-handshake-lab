import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { handleRequest } from "../src/router.ts";
import { tokenizeCode } from "../public/lib/syntax-highlight.js";
import { computeS256Challenge, generateCodeVerifier } from "../public/lib/pkce.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const ORIGIN = "https://mcp-oauth-handshake-lab.kinlan-test.workers.dev";

function createStaticOnlyDeps() {
  return {
    assets: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        return new Response("/* asset */", {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      },
    },
    getLedger() {
      throw new Error("Unexpected ledger call for static asset");
    },
  };
}

describe("Lab CSP, DOM, SVG, Embed, Dark-Mode, Lockfile, and Tone Hygiene", () => {
  it("serves / and static CSS/JS assets with strict headers, no X-Frame-Options, and no-cache without touching the DO", async () => {
    const res = await handleRequest(new Request(`${ORIGIN}/`), createStaticOnlyDeps());
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") ?? "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");

    for (const assetPath of [
      "/styles.css",
      "/app.js",
      "/lib/pkce.js",
      "/lib/syntax-highlight.js",
      "/probe/rebind-frame.js",
      "/probe/rebind-frame.css",
    ]) {
      const aRes = await handleRequest(new Request(`${ORIGIN}${assetPath}`), createStaticOnlyDeps());
      assert.equal(aRes.status, 200, `Expected 200 for ${assetPath}`);
      assert.equal(aRes.headers.get("Cache-Control"), "no-cache", `Expected no-cache for ${assetPath}`);
      assert.equal(aRes.headers.get("X-Content-Type-Options"), "nosniff");
      assert.equal(aRes.headers.get("X-Frame-Options"), null);
    }
  });

  it("configures wrangler.jsonc run_worker_first and OAuthLedger SQLite DO migration", () => {
    const cfg = JSON.parse(fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8"));
    const rwf = cfg.assets?.run_worker_first ?? [];
    for (const pattern of [
      "/",
      "/index.html",
      "/styles.css",
      "/app.js",
      "/lib/*",
      "/probe/*",
      "/.well-known/*",
      "/oauth/*",
      "/cimd/*",
      "/mcp",
      "/mcp/*",
      "/api/*",
    ]) {
      assert.ok(rwf.includes(pattern), `run_worker_first missing ${pattern}`);
    }
    assert.deepEqual(cfg.migrations?.[0]?.new_sqlite_classes, ["OAuthLedger"]);
  });

  it("contains zero unsafe DOM sinks, eval, inline scripts, or inline event handlers", () => {
    const publicFiles = [
      "public/index.html",
      "public/app.js",
      "public/lib/pkce.js",
      "public/lib/syntax-highlight.js",
      "public/probe/rebind-frame.js",
    ];
    for (const rel of publicFiles) {
      const text = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(
        /\b(?:innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|document\.write)\b/.test(text),
        false,
        `${rel} must not use unsafe HTML sink`
      );
      assert.equal(/\beval\s*\(|new\s+Function\s*\(/.test(text), false, `${rel} must not use eval/Function`);
      if (rel.endsWith(".html")) {
        assert.equal(/<script(?![^>]*\bsrc=)/i.test(text), false, `${rel} must not contain inline <script>`);
        assert.equal(/\son[a-z]+\s*=/i.test(text), false, `${rel} must not contain inline on*= handler`);
        assert.equal(/\sstyle\s*=/i.test(text), false, `${rel} must not contain inline style=`);
      }
    }
  });

  it("uses responsive @container arch-diagram with zero <text> in <svg>, dark mode #1c1a17, and ?embed=1 support", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");

    assert.equal(/<text\b/i.test(html), false, "HTML must not contain <text> inside <svg>");
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);
    assert.match(css, /#1c1a17/);
    assert.match(css, /\[data-embed="1"\]/);
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(appJs, /ResizeObserver/);
    assert.match(appJs, /requestAnimationFrame/);

    // Every external link must include rel="noopener noreferrer"
    const links = html.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) ?? [];
    assert.ok(links.length >= 5, "Expected external specification/source links");
    for (const tag of links) {
      assert.match(tag, /rel="noopener noreferrer"/, `External link missing rel="noopener noreferrer": ${tag}`);
    }
  });

  it("contains zero anthropomorphism terms and zero airlock-proxy in package-lock.json", () => {
    const proseFiles = ["public/index.html", "public/app.js", "README.md", "src/oauth-core.ts"];
    const banned = /\b(?:thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
    for (const rel of proseFiles) {
      const text = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(banned.test(text), false, `Anthropomorphic term found in ${rel}`);
    }
    const lock = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    assert.equal(lock.includes("airlock-proxy"), false, "package-lock.json must not reference airlock-proxy");
  });

  it("computes RFC 7636 S256 challenges and losslessly tokenizes syntax blocks", async () => {
    // RFC 7636 Appendix B test vector
    const expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const actual = await computeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert.equal(actual, expected);

    const verifier = generateCodeVerifier(32);
    assert.equal(verifier.length, 43);

    const sample = '{"ok": true, "code": "RFC8707_RESOURCE_MISMATCH"}';
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
  });
});
