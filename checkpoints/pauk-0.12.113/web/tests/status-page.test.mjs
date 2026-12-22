import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (file) => readFileSync(new URL("../src/" + file, import.meta.url), "utf8");
const missing = read("app/not-found.tsx");
const section = read("app/error.tsx");
const globalError = read("app/global-error.tsx");
const page = read("components/status-page.tsx");
const css = read("components/status-page.module.css");

test("status screens contain only fixed copy and same-origin links", () => {
  for (const source of [missing, section, globalError, page]) {
    const markup = source.replace("styles.document", "").replace("window.location.reload()", "");
    assert.doesNotMatch(markup, /\b(?:error|digest|stack|searchParams|params|console|document|location|fetch|dangerouslySetInnerHTML)\b/);
    assert.doesNotMatch(source, /https?:|<script|usePathname|useSearchParams|localStorage|sessionStorage/);
  }
  assert.deepEqual([...page.matchAll(/const \w+ = "(\/[^"]*)";/g)].map((m) => m[1]), ["/", "/sub/", "/seller"]);
  assert.deepEqual([...page.matchAll(/href=\{(\w+)\}/g)].map((m) => m[1]), ["home", "customer", "seller", "home"]);
  assert.doesNotMatch(css, /url\(|@import/i);
});

test("global and section recovery require an explicit action", () => {
  for (const source of [section, globalError]) {
    assert.match(source, /^"use client";/);
    assert.doesNotMatch(source, /setTimeout|setInterval|useEffect|\.submit\(/);
  }
  assert.match(globalError, /<html lang="ru"/);
  assert.match(globalError, /<body>/);
  assert.match(globalError, /name="robots" content="noindex, nofollow"/);
  assert.match(globalError, /recover=\{\(\) => window\.location\.reload\(\)\}/);
  assert.match(section, /recover=\{retry \?\? reset\}/);
  assert.match(page, /<button type="button"[^>]+onClick=\{props\.recover\}/);
});

test("missing page is a static message with accessible navigation", () => {
  assert.doesNotMatch(missing, /"use client"|cookies\(|headers\(/);
  assert.match(missing, /<StatusPage kind="missing"/);
  assert.match(missing, /index: false, follow: false/);
  assert.match(page, /aria-labelledby="status-title"/);
  assert.match(page, /<h1 [^>]+id="status-title"/);
  assert.match(page, /Страница не найдена/);
  assert.match(page, /"alert"/);
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-color-scheme: dark/);
});
