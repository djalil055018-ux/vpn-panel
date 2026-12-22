import { randomBytes } from "node:crypto";

// Only an application-generated nonce may authorize scripts in the document.
// Do not forward a caller's CSP to the HTML renderer.
export function documentPolicy(development = false) {
  const nonce = randomBytes(18).toString("base64");
  const csp = [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    `script-src 'nonce-${nonce}' 'strict-dynamic' 'self'${development ? " 'unsafe-eval'" : ""}`,
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "worker-src 'self' blob:",
    "form-action 'self' https://yoomoney.ru",
  ].join("; ");
  return { nonce, csp };
}

export function securedRequest(headers: Headers, development = false) {
  const { nonce, csp } = documentPolicy(development);
  const request = new Headers(headers);
  request.set("x-nonce", nonce);
  request.set("Content-Security-Policy", csp);
  request.delete("Content-Security-Policy-Report-Only");
  return { request, csp };
}

export function protectDocument(headers: Headers, policy: string) {
  headers.set("Content-Security-Policy", policy);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  headers.set("Cache-Control", "private, no-store, max-age=0");
}
