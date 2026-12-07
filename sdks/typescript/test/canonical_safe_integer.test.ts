// Canonical JSON may not carry an integer token beyond 2^53-1 (SPEC §6.2).
// A whole-number float from 2^53 up to 1e21 prints as such a token, so Go
// refuses to encode it. TypeScript used to sign it, and a cert carrying one
// verified here but failed in Go. This pins the refusal.
import { test } from "node:test";
import assert from "node:assert/strict";

import { canonicalJSON } from "../src/canonical.js";
import { verifierContextHash } from "../src/receipts.js";

const text = (v: unknown) => new TextDecoder().decode(canonicalJSON(v));

test("integers up to 2^53-1 encode; beyond it they are refused", () => {
  assert.equal(text({ n: 9007199254740991 }), '{"n":9007199254740991}');
  assert.equal(text({ n: -9007199254740991 }), '{"n":-9007199254740991}');
  for (const n of [9007199254740992, 1e16, -1e16, 1e20]) {
    assert.throws(() => canonicalJSON({ n }), /outside the safe-integer range/, String(n));
  }
  assert.throws(() => canonicalJSON({ n: 2n ** 53n }), /canonical JSON: integer 9007199254740992 outside/);
  assert.equal(text({ n: 2n ** 53n - 1n }), '{"n":9007199254740991}');
});

test("exponent and fraction forms stay allowed", () => {
  assert.equal(text({ n: 1e21 }), '{"n":1e+21}');
  assert.equal(text({ n: 1.5e300 }), '{"n":1.5e+300}');
  assert.equal(text({ n: 1608882928643910.2 }), '{"n":1608882928643910.2}');
});

test("the error names the integer as Go does", () => {
  assert.throws(
    () => canonicalJSON({ max_amount: 1e16 }),
    { message: "canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]" },
  );
});

test("the context hash refuses an amount beyond the safe-integer range", () => {
  assert.throws(() => verifierContextHash({ requested_amount: 1e16, requested_currency: "USD" }), /safe-integer range/);
  verifierContextHash({ requested_amount: 9007199254740991, requested_currency: "USD" });
});
