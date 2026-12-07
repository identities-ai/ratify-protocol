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
