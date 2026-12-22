import assert from "node:assert/strict";
import test from "node:test";
import {
  clientPriority, expiryTime, expiryWindows, matchesPriority, shortTimeLeft,
} from "../src/lib/client-priorities.ts";
import { trafficQuota } from "../src/lib/usage-policy.ts";

const checkedAt = Date.parse("2026-12-22T09:00:00Z");
const day = 86_400_000;
const at = ms => new Date(checkedAt + ms).toISOString();
const client = { id: "a", expires_at: at(3 * day) };
const month = { client_id: "a", used_bytes: 800, monthly_limit_bytes: 1000, reset_policy: "MONTH" };
function row(person = client, usage = month, now = checkedAt) {
  return clientPriority(person, usage, usage && trafficQuota(usage), now);
}

test("filters use rolling server-time windows including the upper bound", () => {
  assert.deepEqual(expiryWindows, [3, 7, 30]);
  for (const days of expiryWindows) {
    for (const [ms, expected] of [[-1,false],[0,false],[1,true],[days * day,true],[days * day + 1,false]]) {
      const info = row({ ...client, expires_at: at(ms) });
      assert.equal(matchesPriority(info, days, false), expected, `${days} days / ${ms} ms`);
    }
  }
  assert.equal(row({ ...client, expires_at: "2026-12-25T12:00:00.000000+03:00" }).left, 3 * day);
  assert.equal(matchesPriority(row(client, month, checkedAt - 1), 3, false), false);
  assert.equal(matchesPriority(row(client, month, NaN), 3, false), false);
});

test("permanent, unavailable and invalid dates cannot masquerade as expiring clients", () => {
  for (const value of [null, undefined]) assert.equal(expiryTime(value), null);
  for (const value of ["", "broken", "2026-12-23", "2026-12-23T12:00:00", "2027-02-29T00:00:00Z", "2026-12-23T24:00:00Z"]) {
    assert.equal(expiryTime(value), undefined);
  }
  assert.equal(expiryTime("2028-02-29T23:59:59Z"), Date.parse("2028-02-29T23:59:59Z"));
  for (const expires_at of ["", null, undefined]) {
    const info = row({ ...client, expires_at });
    assert.equal(matchesPriority(info, 30, false), false);
    assert.equal(matchesPriority(info, null, true), true);
  }
});

test("the 80% threshold does not include 79.99% or round a partial allowance up to 100%", () => {
  for (const limit of [10000, 8999999999999999, 9000000000000000]) {
    const threshold = limit - Math.floor(limit / 5);
    for (const [used, expected] of [[0,0],[threshold-1,79.9],[threshold,80],[limit-1,99.9],[limit,100],[limit+1,100]]) {
      const info = row(client, { ...month, monthly_limit_bytes: limit, used_bytes: used });
      assert.equal(info.traffic.percent, expected);
      assert.equal(matchesPriority(info, null, true), used >= threshold);
      assert.equal(info.traffic.remaining, Math.max(0, limit - used));
    }
  }
});

test("monthly and continuous counters use their own limits and count imported traffic only once", () => {
  const ordinary = row(client, { ...month, traffic_limit_bytes: 0 });
  assert.equal(ordinary.traffic.continuous, false);
  assert.equal(ordinary.traffic.limit, 1000);
  assert.equal(ordinary.traffic.high, true);
  const legacy = row(client, { ...month, reset_policy: undefined });
  assert.deepEqual(legacy, ordinary);
  const imported = row(client, { ...month, monthly_limit_bytes: 0, reset_policy: "NO_RESET",
    traffic_limit_bytes: 1600, imported_bytes: 600 });
  assert.deepEqual(imported.traffic, {
    used: 800, limit: 1600, percent: 50, remaining: 800, continuous: true, high: false,
  });
  assert.equal(row(client, { ...month, reset_policy: "NO_RESET", traffic_limit_bytes: 1000 }).traffic.high, true);
});

test("unlimited traffic does not count towards exhausted or high usage", () => {
  const info = row(client, { ...month, monthly_limit_bytes: 0, remaining_bytes: 0 });
  assert.equal(info.traffic.percent, null);
  assert.equal(info.traffic.remaining, null);
  assert.equal(matchesPriority(info, null, true), false);
  assert.equal(matchesPriority(info, 7, false), true);
});

test("missing, mismatched and malformed usage is unknown, not zero or unlimited", () => {
  for (const usage of [
    null, { ...month, client_id: "b" }, { ...month, reset_policy: "NO_RESET" },
    { ...month, reset_policy: "OTHER" }, { ...month, monthly_limit_bytes: -1 },
    ...[undefined, null, NaN, -10, 4.5, 2 ** 53, "900"].map(used_bytes => ({ ...month, used_bytes })),
  ]) {
    const info = row(client, usage);
    assert.equal(info.traffic, null);
    assert.equal(matchesPriority(info, null, true), false);
    assert.equal(matchesPriority(info, 3, false), true);
  }
});

test("held imports do not enter either quick filter even if the source claimed active", () => {
  const info = row({ ...client, remnawave_hold: true, directory: { source_status: "ACTIVE" } });
  assert.equal(info.traffic, null);
  assert.equal(info.left, null);
  assert.equal(matchesPriority(info, null, false), true);
  assert.equal(matchesPriority(info, 30, false), false);
  assert.equal(matchesPriority(info, null, true), false);
});

test("expiry and traffic combine by intersection and clearing both includes every row", () => {
  const list = [row(), row({ ...client, expires_at: at(5 * day) }), row(client, null), row({ ...client, expires_at: null })];
  const count = (days, high) => list.filter(info => matchesPriority(info, days, high)).length;
  assert.equal(count(3, false), 2);
  assert.equal(count(3, true), 1);
  assert.equal(count(7, true), 2);
  assert.equal(count(null, true), 3);
  assert.equal(count(null, false), 4);
});

test("remaining time does not promise a full extra day or round a minute to zero", () => {
  assert.equal(shortTimeLeft(1), "< 1 мин.");
  assert.equal(shortTimeLeft(60_000), "1 мин.");
  assert.equal(shortTimeLeft(3_600_000 + 2 * 60_000), "1 ч. 2 мин.");
  assert.equal(shortTimeLeft(day + 3_600_000), "1 дн. 1 ч.");
  assert.equal(shortTimeLeft(30 * day), "30 дн.");
});
