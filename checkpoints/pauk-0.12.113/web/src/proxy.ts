import { type NextRequest, NextResponse } from "next/server";
import { protectDocument, securedRequest } from "@/lib/browser-policy";

// A native form needs the browser's own Origin on the login page.
// Restrict the <noscript> policy to fixed URLs without arbitrary query data.
const signInQueries = new Set([
  "", "?access=1", "?access=1&notice=invalid", "?access=1&notice=wait",
  "?access=1&notice=expired", "?error=invalid", "?error=rate_limit",
  "?changed=1", "?mfa_disabled=1",
]);

export function proxy(request: NextRequest) {
  const { request: headers, csp } = securedRequest(request.headers, process.env.NODE_ENV === "development");
  headers.delete("x-pauk-login-document");
  if (request.nextUrl.pathname === "/login" && signInQueries.has(request.nextUrl.search)) {
    headers.set("x-pauk-login-document", "1");
  }
  const response = NextResponse.next({ request: { headers } });
  protectDocument(response.headers, csp);
  return response;
}

// The root layout reads cookies and renders each document dynamically.
// Preserve the original image CSP, immutable files, API and large import streams.
export const config = {
  matcher: [
    "/((?!_next/|favicon\\.ico$|pauk-emblem\\.png$|(?:file|globe|next|vercel|window)\\.svg$|sub/api/|seller/api/|partners/stores/[^/]+/api/|migrations/remnawave/(?:capture|snapshot)/?$).*)",
  ],
};
