// RFC 8785 writes negative zero as 0 (SPEC §6.1). Go wrote "-0" in signed
// constraint bytes until the GHSA-pfr2 fix; this pins TypeScript's side,
// including polygon points and altitude bounds, and the context hash.
import { test } from "node:test";
import assert from "node:assert/strict";

import { canonicalJSON } from "../src/canonical.js";
import { verifierContextHash } from "../src/receipts.js";

test("negative zero is written as 0 in constraint bytes", () => {
  const nz = -0;
  const constraints = [
    { type: "geo_circle", lat: nz, lon: nz, radius_m: 10 },
    { type: "geo_polygon", points: [[nz, nz], [1, nz], [1, 1]] },
    { type: "geo_bbox", min_lat: nz, max_lat: 1, min_lon: nz, max_lon: 1, min_alt_m: nz, max_alt_m: 5 },
    { type: "max_speed_mps", max_mps: nz },
  ];
  for (const c of constraints) {
    const s = new TextDecoder().decode(canonicalJSON(c));
    assert.ok(!s.includes("-0"), `${c.type}: ${s}`);
  }
});

test("negative zero hashes like zero in the verifier context hash", () => {
  const nz = -0;
  const a = verifierContextHash({ current_lat: nz, current_lon: nz, current_alt_m: nz, current_speed_mps: nz, requested_amount: nz, requested_currency: "USD" });
  const b = verifierContextHash({ current_lat: 0, current_lon: 0, current_alt_m: 0, current_speed_mps: 0, requested_amount: 0, requested_currency: "USD" });
  assert.deepEqual(a, b);
});

test("signing path writes negative zero as 0, altitude bounds included", async () => {
  const { canonicalConstraintDict } = await import("../src/crypto.js");
  const dict = canonicalConstraintDict({
    type: "geo_bbox", min_lat: -0, max_lat: 1, min_lon: -0, max_lon: 1, min_alt_m: -0, max_alt_m: 5,
  });
  assert.equal(
    new TextDecoder().decode(canonicalJSON(dict)),
    '{"max_alt_m":5,"max_lat":1,"max_lon":1,"min_alt_m":0,"min_lat":0,"min_lon":0,"type":"geo_bbox"}',
  );
});

test("context hash presence follows Go", () => {
  const empty = verifierContextHash({});
  // Latitude without longitude is no location; a currency without an amount is no amount.
  assert.deepEqual(verifierContextHash({ current_lat: 12.5 }), empty);
  assert.deepEqual(verifierContextHash({ requested_currency: "USD" }), empty);
  assert.deepEqual(verifierContextHash({ current_alt_m: 30 }), empty);
});

test("max_rate refuses NaN, infinity and non-numbers with one message", async () => {
  const { evaluateConstraints } = await import("../src/constraints.js");
  const cert = { cert_id: "cert", constraints: [{ type: "max_rate", count: 5, window_s: 60 }] } as never;
  for (const bad of [NaN, Infinity, null, "3", true]) {
    const got = await evaluateConstraints(cert, { invocations_in_window: () => bad as number }, 0);
    assert.equal(got, "constraint[0] (max_rate): constraint_unverifiable: rate counter returned an invalid count", String(bad));
  }
  const neg = await evaluateConstraints(cert, { invocations_in_window: () => -1.5 }, 0);
  assert.equal(neg, "constraint[0] (max_rate): constraint_unverifiable: rate counter returned negative count -1.5");
});

test("context hash refuses non-numbers and non-finite values", () => {
  for (const bad of ["12.5", true, NaN, Infinity]) {
    assert.throws(() => verifierContextHash({ current_speed_mps: bad as number }), /must be a finite number/, String(bad));
  }
});
