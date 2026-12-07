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

// Every verify path must fail closed, as Go does, rather than throw when a
// value has no canonical form.
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeProofBundle, decodeSessionToken, verifyBundle, verifySessionTokenE } from "../src/index.js";
import { toWireText } from "./helpers/wire_text.js";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors", "v1");
const fixture = (name: string) => JSON.parse(readFileSync(join(FIXTURES, name), "utf8"));

test("verify returns policy_error when the context amount has no canonical form", async () => {
  const fx = fixture("happy_path_depth_1.json");
  const bundle = decodeProofBundle(toWireText(fx.bundle));
  const got = await verifyBundle(bundle, {
    required_scope: fx.expected.verify_options.required_scope,
    now: fx.expected.verify_options.now,
    context: { requested_amount: 1e16, requested_currency: "USD" },
    policy_verdict: {
      version: 1, verdict_id: "v", agent_id: bundle.agent_id, scope: "meeting:attend", allow: true,
      context_hash: new Uint8Array(32), issued_at: 0, valid_until: 1, mac: new Uint8Array(32),
    },
    policy_secret: new Uint8Array(32).fill(7),
  });
  assert.equal(got.valid, false);
  assert.equal(got.identity_status, "invalid");
  assert.equal(
    got.error_reason,
    "policy_error: verifier context hash failed: canonicalizing verifier context: canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]",
  );
});

test("session token MAC check fails closed for an out-of-range field", () => {
  const fx = fixture("session_token_valid.json");
  const token = decodeSessionToken(JSON.stringify(fx.session_token.token));
  token.valid_until = 2 ** 53;
  const err = verifySessionTokenE(token, new Uint8Array(32).fill(1), 0);
  assert.match(err ?? "", /^serializing session token for MAC check: canonical JSON: integer 9007199254740992 outside/);
});

// An integer field (a Go int64) has no 1e+21 form, though a float field does.
import { chainHash, decodeDelegationCert, delegationSignBytes, issuePolicyVerdict, sessionTokenSignBytes } from "../src/index.js";

test("integer fields refuse 1e21 and fractions; float fields still carry 1e21", () => {
  const fx = fixture("session_token_valid.json");
  const token = decodeSessionToken(JSON.stringify(fx.session_token.token));
  token.valid_until = 1e21;
  assert.throws(() => sessionTokenSignBytes(token), /^Error: canonical JSON: integer 1e\+21 outside the safe-integer range/);
  token.valid_until = 1.5;
  assert.throws(() => sessionTokenSignBytes(token), /canonical JSON: expected an integer, got 1.5/);
  assert.throws(
    () => issuePolicyVerdict("v", "a", "s", true, new Uint8Array(32), 0, 1e21, new Uint8Array(32).fill(1)),
    /integer 1e\+21 outside the safe-integer range/,
  );

  const cert = decodeDelegationCert(toWireText(fixture("happy_path_depth_1.json").cert_chain[0]));
  cert.constraints = [{ type: "max_amount", max_amount: 1e21, currency: "USD" }];
  assert.match(new TextDecoder().decode(delegationSignBytes(cert)), /"max_amount":1e\+21,/);
  cert.expires_at = 1e21;
  assert.throws(() => delegationSignBytes(cert), /integer 1e\+21 outside/);
});

test("chain hash names the cert that has no canonical form, as Go does", () => {
  const raw = fixture("constraint_max_amount_beyond_safe_integer_rejected.json");
  const chain = raw.cert_chain.map((c: unknown) => decodeDelegationCert(toWireText(c)));
  assert.throws(
    () => chainHash(chain),
    { message: "cert 0: canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]" },
  );
});

import { bundleHash } from "../src/receipts.js";

test("bundle hash checks integer fields inside Go's wrapper", () => {
  const bundle = decodeProofBundle(toWireText(fixture("happy_path_depth_1.json").bundle));
  bundle.challenge_at = 2 ** 53;
  assert.throws(() => bundleHash(bundle), {
    message: "canonicalizing bundle for hash: canonical JSON: integer 9007199254740992 outside the safe-integer range [-(2^53-1), 2^53-1]",
  });
  bundle.challenge_at = 0;
  for (const bad of [1.5, 1e21]) {
    bundle.stream_seq = bad;
    assert.throws(() => bundleHash(bundle), /^Error: canonicalizing bundle for hash: canonical JSON: /);
  }
  bundle.stream_seq = 2 ** 53 - 1;
  assert.equal(bundleHash(bundle).length, 32);
});
