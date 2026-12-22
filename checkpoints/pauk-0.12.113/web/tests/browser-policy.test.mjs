import assert from "node:assert/strict";
import { test } from "node:test";
import { documentPolicy, protectDocument, securedRequest } from "../src/lib/browser-policy.ts";

test("every page gets a separate 144-bit nonce, matching its script rules", () => {
  const values = new Set();
  for (let i = 0; i < 128; i++) {
    const { csp, nonce } = documentPolicy();
    assert.match(nonce, /^[A-Za-z0-9+/]{24}$/);
    assert.equal(Buffer.from(nonce, "base64").length, 18);
    assert.ok(csp.split("; ").includes(`script-src 'nonce-${nonce}' 'strict-dynamic' 'self'`));
    assert.ok(!csp.includes("unsafe-eval"));
    values.add(nonce);
  }
  assert.equal(values.size, 128);
});

test("forwarded renderer headers use a fresh nonce and ignore the incoming policy", () => {
  const original = new Headers({ "X-Nonce": "supplied", "content-security-policy": "incoming",
    "Content-Security-Policy-Report-Only": "incoming", cookie: "fixture=sample", RSC: "1" });
  const { request, csp } = securedRequest(original);
  assert.notEqual(request.get("x-nonce"), "supplied");
  assert.equal(request.get("content-security-policy"), csp);
  assert.ok(csp.includes(`'nonce-${request.get("x-nonce")}'`));
  assert.equal(request.has("content-security-policy-report-only"), false);
  assert.equal(original.get("content-security-policy"), "incoming");
  assert.equal(request.get("cookie"), "fixture=sample");
  assert.equal(request.get("RSC"), "1");
});

test("only policy and privacy headers go into the response", () => {
  const headers = new Headers({ Vary: "RSC", "Cache-Control": "public" });
  const { csp } = securedRequest(new Headers({ cookie: "fixture=sample" }));
  protectDocument(headers, csp);
  protectDocument(headers, csp);
  assert.equal(headers.get("Content-Security-Policy"), csp);
  assert.equal(headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(headers.get("X-Frame-Options"), "DENY");
  assert.equal(headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(headers.get("Cache-Control"), "private, no-store, max-age=0");
  assert.match(headers.get("X-Robots-Tag"), /noindex/);
  assert.match(headers.get("Permissions-Policy"), /microphone=\(\)/);
  assert.equal(headers.get("Vary"), "RSC");
  assert.equal(headers.has("Cookie"), false);
  assert.equal(headers.has("x-nonce"), false);
});

test("document restrictions preserve self-hosted media and the payment form", () => {
  const tokens = documentPolicy().csp.split("; ");
  for (const directive of ["default-src 'self'", "frame-ancestors 'none'", "frame-src 'none'", "object-src 'none'",
    "script-src-attr 'none'", "base-uri 'none'", "connect-src 'self'", "img-src 'self' data: blob:",
    "form-action 'self' https://yoomoney.ru"]) assert.ok(tokens.includes(directive));
  assert.ok(documentPolicy(true).csp.includes("'unsafe-eval'"));
  assert.ok(!documentPolicy(false).csp.includes("'unsafe-eval'"));
});
