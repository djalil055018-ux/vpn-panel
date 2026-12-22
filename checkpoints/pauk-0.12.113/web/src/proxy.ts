import { type NextRequest, NextResponse } from "next/server";
import { protectDocument, securedRequest } from "@/lib/browser-policy";

export function proxy(request: NextRequest) {
  const { request: headers, csp } = securedRequest(request.headers, process.env.NODE_ENV === "development");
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
