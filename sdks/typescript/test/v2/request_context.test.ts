// The request context of SPEC-v2 §5.2, mirroring Go validateV2RequestContext.

import { test } from "node:test";
import assert from "node:assert/strict";

import { v2ErrorClassOf } from "../../src/errors_v2.js";
import { validateV2RequestContext } from "../../src/verify_v2.js";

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
