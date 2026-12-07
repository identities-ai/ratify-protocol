// The request context of SPEC-v2 §5.2 and the time_window denial detail,
// mirroring Go validateV2RequestContext and evaluateConstraintV2.

import { test } from "node:test";
import assert from "node:assert/strict";

import { evaluateConstraintV2, type ConstraintContextV2 } from "../../src/constraints_v2.js";
import { v2ErrorClassOf } from "../../src/errors_v2.js";
import { TZDB_VERSION_V2 } from "../../src/tzdb_v2.js";
import { validateV2RequestContext, verifyProofBundleV2 } from "../../src/verify_v2.js";
import { load, unb64 } from "./helpers.js";
import { buildVerifyRequest, zeroCounts } from "./verify_harness.js";

test("request context: has_amount with an absent amount is configuration_invalid", () => {
  // A max_amount constraint never passes by omission: an absent amount must
  // not be read as 0 and pass a limit, so it is rejected before claim.
  for (const requestedAmountMicros of [undefined, null as unknown as undefined]) {
    assert.throws(
      () => validateV2RequestContext({ hasAmount: true, requestedCurrency: "USD", requestedAmountMicros }),
      (err: unknown) => {
        assert.equal(v2ErrorClassOf(err), "configuration_invalid");
        assert.match((err as Error).message, /v2 request amount and currency must be supplied together with has_amount/);
        return true;
      },
    );
  }
  // An explicit zero amount is a real request and stays valid.
  validateV2RequestContext({ hasAmount: true, requestedCurrency: "USD", requestedAmountMicros: 0 });
});

test("request context: presence flags and text members must have their types", () => {
  // JavaScript callers can build a context from parsed JSON; a wrong type is
  // a configuration error, not a value read loosely.
  const bad = [
    { hasResource: true, requestedResourceID: 123 },
    { hasAmount: "true", requestedAmountMicros: 0, requestedCurrency: "USD" },
  ] as unknown as ConstraintContextV2[];
  for (const c of bad) {
    assert.throws(() => validateV2RequestContext(c), (err: unknown) => v2ErrorClassOf(err) === "configuration_invalid");
  }
});

test("time_window denial names the local time as HH:MM like the other SDKs", () => {
  const now = Date.UTC(2027, 0, 15, 8, 5) / 1000;
  assert.throws(
    () => evaluateConstraintV2({ type: "time_window", start: "09:00", end: "17:00", tz: "UTC" }, {}, TZDB_VERSION_V2, now),
    { message: "current 08:05 is outside [09:00, 17:00] UTC" },
  );
});

test("harness: an absent amount reaches the SDK as absent", async () => {
  // The shared-vector harness must not read an absent requested_amount_micros
  // as 0: here 0 would pass the vector's max_amount 0 constraint.
  const ordering = load("verifier-ordering.json");
  const base = ordering.vectors.find((v: { name: string }) => v.name === "amount_zero_zero");
  const v = { ...base, request_context: { has_resource: false, has_amount: true, requested_currency: "USD" } };
  const { req, cb } = await buildVerifyRequest(v, unb64(ordering.bundles_b64[v.bundle]), zeroCounts());
  let claims = 0;
  const claimStore = new Proxy({}, { get: () => () => { claims++; throw new Error("claim store consulted"); } });
  const outcome = await verifyProofBundleV2(req, { ...cb, claimStore: claimStore as never });
  assert.deepEqual([outcome.stage, outcome.errorClass, claims], ["preflight", "configuration_invalid", 0]);
});
