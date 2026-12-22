import assert from "node:assert/strict";
import test from "node:test";
import { globallyRoutableIPv4, ownCoverDomain } from "../src/lib/node-cover.ts";

test("node-domain candidates exclude the configured panel and subscription hosts", () => {
  const panel = process.env.VPN_PLATFORM_PUBLIC_URL, subscription = process.env.VPN_PLATFORM_SUBSCRIPTION_URL;
  process.env.VPN_PLATFORM_PUBLIC_URL = "https://admin.seller.invalid:8443";
  process.env.VPN_PLATFORM_SUBSCRIPTION_URL = "https://profiles.seller.invalid";
  try {
    for (const valid of ["node.seller.invalid", "nl-2.seller.invalid", "node.another.invalid"]) assert(ownCoverDomain(valid));
    for (const invalid of ["admin.seller.invalid", "profiles.seller.invalid", "localhost", "127.0.0.1",
      "node.seller.invalid/path", "https://node.seller.invalid", "-node.seller.invalid", "node.seller.invalid\n"])
      assert(!ownCoverDomain(invalid), invalid);
  } finally {
    if (panel === undefined) delete process.env.VPN_PLATFORM_PUBLIC_URL; else process.env.VPN_PLATFORM_PUBLIC_URL = panel;
    if (subscription === undefined) delete process.env.VPN_PLATFORM_SUBSCRIPTION_URL; else process.env.VPN_PLATFORM_SUBSCRIPTION_URL = subscription;
  }
});

test("the cover check cannot connect to private or reserved IPv4 addresses", () => {
  for (const ip of ["0.0.0.0", "10.1.2.3", "127.0.0.1", "169.254.169.254", "172.31.0.1",
    "192.168.1.2", "100.100.100.200", "192.0.2.1", "198.18.1.2", "203.0.113.1",
    "224.0.0.1", "255.255.255.255", "::ffff:127.0.0.1", "192.168.1.256"]) assert(!globallyRoutableIPv4(ip));
  assert(globallyRoutableIPv4("8.8.8.8"));
});
