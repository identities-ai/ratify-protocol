"""Verify — the core verifier. Mirrors the Go reference verify.go exactly.

v1 uses hybrid signatures (Ed25519 + ML-DSA-65); both component signatures
must verify for any signature check to pass.
"""
from __future__ import annotations

import time
import warnings
from dataclasses import dataclass
from typing import Optional

from .challenge_store import UNKNOWN_CHALLENGE
from .constraints import evaluate_constraints
from .crypto import (
    transaction_receipt_sign_bytes,
    verify_both,
    verify_challenge_signature_e,
    verify_delegation_signature_e,
    verify_session_token_e,
)
from .scope import SCOPE_IDENTITY_DELEGATE, intersect_scopes, validate_scopes
from .types import (
    CHALLENGE_WINDOW_SECONDS,
    ED25519_PUBLIC_KEY_SIZE,
    MAX_CONSTRAINTS_PER_CERT,
    MAX_DELEGATION_CHAIN_DEPTH,
    MAX_IDENTIFIER_LENGTH_BYTES,
    MAX_SCOPE_LENGTH_BYTES,
    MAX_SCOPES_PER_CERT,
    MLDSA65_PUBLIC_KEY_SIZE,
    PROTOCOL_VERSION,
    HybridPublicKey,
    HybridSignature,
    ProofBundle,
    SessionToken,
    TransactionReceipt,
    TransactionReceiptResult,
    VerifyOptions,
    VerifyResult,
)


def verify_bundle(bundle: ProofBundle, opts: VerifyOptions = None) -> VerifyResult:
    """Validate a ProofBundle against the Ratify Protocol.

    Check sequence (abridged; see SPEC.md §10 for the authoritative list):
      1. Structural (non-empty chain, depth bound, challenge present, pubkey lens).
      2. Agent binding (bundle's agent_pub_key / agent_id == leaf cert's subject).
      3. Per-cert: version, temporal validity, revocation, hybrid signature, linkage.
      4. Challenge freshness + hybrid signature.
      5. Effective scope (intersection across chain) contains required_scope.
      6. Optional advanced policy (SPEC §17.2) — fail-closed.

    Fail-closed: any single-component signature failure fails the whole check.
    Audit hook (SPEC §17.3) is invoked at the end on every call (success
    AND failure). Provider errors from audit are intentionally swallowed.
    """
    if opts is None:
        opts = VerifyOptions()
    res = _verify_bundle_inner(bundle, opts)
    if opts.audit is not None:
        try:
            opts.audit.log_verification(res, bundle)
        except Exception:
            # Audit MUST NOT alter the verdict. SPEC §17.3.
            pass
    return res


def _verify_bundle_inner(bundle: ProofBundle, opts: VerifyOptions) -> VerifyResult:
    now = opts.now if opts.now is not None else int(time.time())

    # --- Basic structure ---
    if not bundle.delegations:
        return _invalid("no_delegations", "proof bundle contains no delegation certificates")
    if len(bundle.delegations) > MAX_DELEGATION_CHAIN_DEPTH:
        return _invalid("chain_too_deep", "delegation chain exceeds maximum depth")
    if not bundle.challenge:
        return _invalid("no_challenge", "proof bundle contains no challenge")
    # Input bounds (SPEC §5.1). Codecs enforce these during decode; the
    # verifier re-enforces them so bundles constructed in-process are held to
    # the same bounds. Violations are structural: `invalid`, no new status.
    for i, cert in enumerate(bundle.delegations):
        if len(cert.scope) > MAX_SCOPES_PER_CERT:
            return _invalid(
                "invalid",
                f"cert {i} carries {len(cert.scope)} scopes, exceeding "
                f"MAX_SCOPES_PER_CERT ({MAX_SCOPES_PER_CERT})",
            )
        if len(cert.constraints) > MAX_CONSTRAINTS_PER_CERT:
            return _invalid(
                "invalid",
                f"cert {i} carries {len(cert.constraints)} constraints, exceeding "
                f"MAX_CONSTRAINTS_PER_CERT ({MAX_CONSTRAINTS_PER_CERT})",
            )
        for s in cert.scope:
            n = len(s.encode("utf-8"))
            if n > MAX_SCOPE_LENGTH_BYTES:
                return _invalid(
                    "invalid",
                    f"cert {i} carries a scope of {n} bytes, exceeding "
                    f"MAX_SCOPE_LENGTH_BYTES ({MAX_SCOPE_LENGTH_BYTES})",
                )
        for c in cert.constraints:
            n = len(c.resource_id.encode("utf-8"))
            if n > MAX_IDENTIFIER_LENGTH_BYTES:
                return _invalid(
                    "invalid",
                    f"cert {i} constraint resource_id is {n} bytes, exceeding "
                    f"MAX_IDENTIFIER_LENGTH_BYTES ({MAX_IDENTIFIER_LENGTH_BYTES})",
                )
    if bundle.session_context and len(bundle.session_context) != 32:
        return _invalid(
            "invalid_session_context",
            f"session_context must be 32 bytes, got {len(bundle.session_context)}",
        )
    if opts.session_context and len(opts.session_context) != 32:
        return _invalid(
            "invalid_session_context",
            f"verify option session_context must be 32 bytes, got {len(opts.session_context)}",
        )
    if opts.session_context:
        if not bundle.session_context:
            return _invalid(
                "missing_session_context",
                "verifier requires a session-bound challenge but bundle has no session_context",
            )
        if bundle.session_context != opts.session_context:
            return _invalid(
                "session_context_mismatch",
                "bundle session_context does not match verifier context",
            )
    elif bundle.session_context:
        return _invalid(
            "session_context_unverifiable",
            "bundle has session_context but verifier did not provide one",
        )

    # --- Single-use challenge: locate WITHOUT consuming (SPEC §10) ---
    # An unknown, expired, already-consumed, or wrongly-bound challenge is
    # rejected before any signature work; the record is not touched, so a
    # forged presentation cannot burn a legitimate challenge. Store
    # failures — rejection reasons AND raised exceptions — are normalized
    # to the canonical UNKNOWN_CHALLENGE detail so no failure mode is
    # distinguishable in the public result (fail closed).
    if opts.challenge_store is not None:
        if not _challenge_store_allows(
            opts.challenge_store.validate, bundle.challenge, opts.session_context, now
        ):
            return _invalid("unknown_challenge", UNKNOWN_CHALLENGE)

    # --- v1.1 stream binding checks (SPEC §5.8, §6.4.2) ---
    if bundle.stream_id and len(bundle.stream_id) != 32:
        return _invalid(
            "invalid_stream_id",
            f"stream_id must be 32 bytes, got {len(bundle.stream_id)}",
        )
    if not bundle.stream_id and bundle.stream_seq != 0:
        return _invalid("invalid_stream_seq", "stream_seq set without stream_id")
    if bundle.stream_id and bundle.stream_seq < 1:
        return _invalid(
            "invalid_stream_seq",
            f"stream_seq must be >=1, got {bundle.stream_seq}",
        )
    if opts.stream is not None:
        if len(opts.stream.stream_id) != 32:
            return _invalid(
                "invalid_stream_id",
                f"verify option stream_id must be 32 bytes, got {len(opts.stream.stream_id)}",
            )
        if not bundle.stream_id:
            return _invalid(
                "missing_stream_context",
                "verifier requires a stream-bound challenge but bundle has no stream_id",
            )
        if bundle.stream_id != opts.stream.stream_id:
            return _invalid(
                "stream_id_mismatch",
                "bundle stream_id does not match verifier stream context",
            )
        expected = opts.stream.last_seen_seq + 1
        if bundle.stream_seq <= opts.stream.last_seen_seq:
            return _invalid(
                "stream_seq_replay",
                f"stream_seq {bundle.stream_seq} already seen "
                f"(last={opts.stream.last_seen_seq})",
            )
        if bundle.stream_seq != expected:
            return _invalid(
                "stream_seq_skip",
                f"stream_seq {bundle.stream_seq} skips expected {expected}",
            )
    elif bundle.stream_id:
        return _invalid(
            "stream_context_unverifiable",
            "bundle has stream_id but verifier did not provide a stream context",
        )

    key_err = _validate_hybrid_pubkey_lens(bundle.agent_pub_key, "agent")
    if key_err:
        return _invalid("invalid_agent_key", key_err)

    first_cert = bundle.delegations[0]
    # Human root = last cert's issuer. Reported on both success and failure
    # paths for audit consistency.
    human_id = bundle.delegations[-1].issuer_id

    if not _hybrid_pub_key_equal(bundle.agent_pub_key, first_cert.subject_pub_key):
        return _invalid("key_mismatch", "agent public key does not match delegation subject")
    if bundle.agent_id != first_cert.subject_id:
        return _invalid("id_mismatch", "agent ID does not match delegation subject ID")

    if opts.force_revocation_check and opts.is_revoked is None and opts.revocation is None:
        return _invalid(
            "force_revocation_no_callback",
            "force_revocation_check is true but neither is_revoked nor revocation provider is set",
        )

    # --- Per-cert checks ---
    for i, cert in enumerate(bundle.delegations):
        if cert.version != PROTOCOL_VERSION:
            return _invalid("version_mismatch", f"cert {i} has unsupported version {cert.version}")
        # Scope vocabulary validation (SPEC §9): every granted scope must be
        # canonical, a wildcard, or a custom: extension. Checked before any
        # scope arithmetic so invalid vocabulary can never reach the
        # effective-scope intersection.
        scope_err = validate_scopes(cert.scope)
        if scope_err is not None:
            return _fail_with_status("invalid_scope", f"cert {i}: {scope_err}")
        if now > cert.expires_at:
            return _expired(human_id, bundle.agent_id)
        if now < cert.issued_at:
            return _invalid("not_yet_valid", f"cert {i} is not yet valid")
        # Revocation: provider (SPEC §17.1) takes precedence over legacy closure.
        if opts.revocation is not None:
            rev, rev_err = opts.revocation.is_revoked(cert.cert_id)
            if rev_err is not None:
                return _invalid(
                    "revocation_error",
                    f"cert {i}: revocation lookup failed: {rev_err}",
                )
            if rev:
                return _revoked(human_id, bundle.agent_id)
        elif opts.is_revoked is not None:
            # Legacy v1 closure. Emit a DeprecationWarning per SPEC §17.11
            # the first time this code path is reached. Scheduled for
            # removal in v1.0.0-beta.1; new code should use opts.revocation.
            warnings.warn(
                "VerifyOptions.is_revoked is deprecated and will be removed "
                "in v1.0.0-beta.1. Use VerifyOptions.revocation "
                "(RevocationProvider) instead — see SPEC §17.1 / §17.11.",
                DeprecationWarning,
                stacklevel=3,
            )
            if opts.is_revoked(cert.cert_id):
                return _revoked(human_id, bundle.agent_id)
        sig_err = verify_delegation_signature_e(cert)
        if sig_err is not None:
            return _invalid("bad_signature", f"cert {i}: {sig_err}")
        # Constraint evaluation — each cert's first-class constraints must all
        # pass against the caller-supplied VerifierContext. Fail-closed.
        # With a challenge store in play, constraint evaluation is deferred
        # until after the challenge is consumed (SPEC §10): a
        # cryptographically valid presentation spends its challenge even
        # when a constraint subsequently denies it, so denial outcomes
        # cannot be probed with one liveness proof.
        if opts.challenge_store is None:
            constraint_failure = _evaluate_cert_constraints(cert, i, opts, now)
            if constraint_failure is not None:
                return constraint_failure
        # Chain linkage
        if i + 1 < len(bundle.delegations):
            nxt = bundle.delegations[i + 1]
            if cert.issuer_id != nxt.subject_id:
                return _invalid(
                    "broken_chain",
                    f"cert {i} issuer does not match cert {i + 1} subject",
                )
            if not _hybrid_pub_key_equal(cert.issuer_pub_key, nxt.subject_pub_key):
                return _invalid(
                    "broken_chain_keys",
                    f"cert {i} issuer key does not match cert {i + 1} subject key",
                )
            # Sub-delegation gate: parent cert must have explicitly granted
            # identity:delegate — sensitive, never from wildcard expansion.
            if SCOPE_IDENTITY_DELEGATE not in nxt.scope:
                return _fail_with_status(
                    "delegation_not_authorized",
                    f"cert {i} issued by a subject whose parent cert {i + 1} "
                    f'did not grant "{SCOPE_IDENTITY_DELEGATE}"',
                )

    # --- Liveness ---
    challenge_age = now - bundle.challenge_at
    if challenge_age < 0 or challenge_age > CHALLENGE_WINDOW_SECONDS:
        return _invalid(
            "stale_challenge",
            f"challenge is {challenge_age} seconds old (max {CHALLENGE_WINDOW_SECONDS})",
        )
    ch_err = verify_challenge_signature_e(
        bundle.challenge,
        bundle.challenge_at,
        bundle.challenge_sig,
        bundle.agent_pub_key,
        bundle.session_context,
        bundle.stream_id,
        bundle.stream_seq,
    )
    if ch_err is not None:
        return _invalid("bad_challenge_sig", f"challenge signature verification failed: {ch_err}")

    # --- Single-use challenge: atomic consume (SPEC §10) ---
    # Structure, chain, and challenge signature have all verified, so this
    # presentation is cryptographically the agent's. Consume the challenge
    # now — before authorization evaluation — so a later replay of the
    # same challenge fails even if this presentation is subsequently
    # denied.
    if opts.challenge_store is not None:
        if not _challenge_store_allows(
            opts.challenge_store.consume, bundle.challenge, opts.session_context, now
        ):
            return _invalid("unknown_challenge", UNKNOWN_CHALLENGE)
        # Deferred constraint evaluation (skipped in the per-cert loop
        # above when a store is present).
        for i, cert in enumerate(bundle.delegations):
            constraint_failure = _evaluate_cert_constraints(cert, i, opts, now)
            if constraint_failure is not None:
                return constraint_failure

    # --- Effective scope ---
    scope_lists = [cert.scope for cert in bundle.delegations]
    effective = intersect_scopes(*scope_lists)

    if opts.required_scope:
        if opts.required_scope not in effective:
            return _fail_with_status(
                "scope_denied",
                f'required scope "{opts.required_scope}" not in effective delegation scope',
            )

    result = VerifyResult(
        valid=True,
        identity_status="authorized_agent",
        human_id=human_id,
        agent_id=bundle.agent_id,
        granted_scope=effective,
    )

    # --- Anchor resolution (SPEC §17.8) ---
    if opts.anchor_resolver is not None:
        try:
            anchor = opts.anchor_resolver.resolve_anchor(human_id)
        except Exception:  # noqa: BLE001
            anchor = None  # non-fatal
        if anchor is not None:
            result.anchor = anchor

    # --- Advanced Policy Gating (SPEC §17.2 / §17.6) ---
    if (
        opts.policy_verdict is not None
        and opts.required_scope
        and opts.policy_secret is not None
    ):
        from .crypto import verifier_context_hash, verify_policy_verdict_e
        try:
            ctx_hash = verifier_context_hash(opts.context)
            verdict_err = verify_policy_verdict_e(
                opts.policy_verdict,
                opts.policy_secret,
                bundle.agent_id,
                opts.required_scope,
                ctx_hash,
                now,
            )
        except Exception as e:  # noqa: BLE001
            return _invalid("policy_error", f"verifier context hash failed: {e}")
        if verdict_err is None:
            return result  # cached allow — skip live policy
        if verdict_err.startswith("policy_verdict_denied"):
            return _fail_with_status(
                "scope_denied",
                "policy verdict (cached) denied access",
            )
        # else: stale verdict — fall through to live policy

    if opts.policy is not None:
        try:
            allow, pol_err = opts.policy.evaluate_policy(bundle, opts.context)
        except Exception as e:
            return _invalid("policy_error", f"advanced policy evaluation failed: {e}")
        if pol_err is not None:
            return _invalid("policy_error", f"advanced policy evaluation failed: {pol_err}")
        if not allow:
            return _fail_with_status(
                "scope_denied",
                "advanced policy evaluation denied access",
            )

    return result


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------

def _challenge_store_allows(op, challenge: bytes, session_context: bytes, now: int) -> bool:
    """Run a ChallengeStore operation fail-closed: a rejection reason OR a
    raised exception both come back as "rejected." The store's text is
    discarded — the caller always reports the canonical UNKNOWN_CHALLENGE
    detail so no store failure mode is distinguishable. Stores wanting
    operational detail should log internally."""
    try:
        return op(challenge, session_context, now) is None
    except Exception:
        return False


def _hybrid_pub_key_equal(a: HybridPublicKey, b: HybridPublicKey) -> bool:
    return a.ed25519 == b.ed25519 and a.ml_dsa_65 == b.ml_dsa_65


def _validate_hybrid_pubkey_lens(pub: HybridPublicKey, label: str) -> str | None:
    if len(pub.ed25519) != ED25519_PUBLIC_KEY_SIZE:
        return f"{label} Ed25519 public key has wrong length: {len(pub.ed25519)}"
    if len(pub.ml_dsa_65) != MLDSA65_PUBLIC_KEY_SIZE:
        return f"{label} ML-DSA-65 public key has wrong length: {len(pub.ml_dsa_65)}"
    return None


def _evaluate_cert_constraints(cert, i: int, opts: VerifyOptions, now: int) -> Optional[VerifyResult]:
    """Run one cert's constraint evaluation and map a failure to its
    identity status; None means the constraints passed."""
    constraint_err = evaluate_constraints(
        cert, opts.context, now, opts.constraint_evaluators
    )
    if constraint_err is None:
        return None
    status = "constraint_denied"
    if "constraint_unverifiable" in constraint_err:
        status = "constraint_unverifiable"
    elif "constraint_unknown" in constraint_err:
        status = "constraint_unknown"
    return _fail_with_status(status, f"cert {i}: {constraint_err}")


def _invalid(reason: str, msg: str) -> VerifyResult:
    return VerifyResult(
        valid=False,
        identity_status="invalid",
        error_reason=f"{reason}: {msg}",
    )


def _fail_with_status(status, msg: str) -> VerifyResult:
    """Constructor for failures with their own identity_status (scope_denied,
    constraint_denied, etc). Mirrors Go's failWithStatus."""
    return VerifyResult(
        valid=False,
        identity_status=status,
        error_reason=f"{status}: {msg}",
    )


def _expired(human_id: str, agent_id: str) -> VerifyResult:
    return VerifyResult(
        valid=False,
        identity_status="expired",
        human_id=human_id,
        agent_id=agent_id,
        error_reason="delegation certificate has expired",
    )


def _revoked(human_id: str, agent_id: str) -> VerifyResult:
    return VerifyResult(
        valid=False,
        identity_status="revoked",
        human_id=human_id,
        agent_id=agent_id,
        error_reason="delegation certificate has been revoked",
    )


# ----------------------------------------------------------------------
# v1.1 transaction receipt verification
# ----------------------------------------------------------------------

def verify_transaction_receipt(
    receipt: TransactionReceipt,
    now: Optional[int] = None,
) -> TransactionReceiptResult:
    """Verify a TransactionReceipt's envelope per SPEC section 5.14.

    Checks version, non-empty fields, party_id uniqueness, signature
    coverage, proof_bundle validity, agent_id/pubkey binding, and party
    signature verification over the canonical signable. Atomic: any single
    failure fails the whole receipt.
    """
    if now is None:
        now = int(time.time())

    # --- Structural ---
    if receipt.version != PROTOCOL_VERSION:
        return TransactionReceiptResult(
            valid=False,
            error_reason=f"version_mismatch: unsupported version {receipt.version}",
        )
    if not receipt.transaction_id:
        return TransactionReceiptResult(
            valid=False,
            error_reason="missing_transaction_id: transaction_id must not be empty",
        )
    if not receipt.terms_schema_uri:
        return TransactionReceiptResult(
            valid=False,
            error_reason="missing_terms_schema_uri: terms_schema_uri must not be empty",
        )
    if not receipt.terms_canonical_json:
        return TransactionReceiptResult(
            valid=False,
            error_reason="missing_terms_canonical_json: terms_canonical_json must not be empty",
        )
    if not receipt.parties:
        return TransactionReceiptResult(
            valid=False,
            error_reason="no_parties: receipt must list at least one party",
        )

    # Party ID uniqueness
    party_idx: dict[str, int] = {}
    for i, p in enumerate(receipt.parties):
        if not p.party_id:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f"empty_party_id: party {i} has no party_id",
            )
        if p.party_id in party_idx:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f'duplicate_party_id: "{p.party_id}" listed more than once',
            )
        party_idx[p.party_id] = i

    # Signature coverage: each sig must reference a known party, no dups,
    # every party must have exactly one sig.
    sig_by_party: dict[str, int] = {}
    for i, s in enumerate(receipt.party_signatures):
        if s.party_id not in party_idx:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f'unknown_party_signature: signature {i} references unknown party_id "{s.party_id}"',
            )
        if s.party_id in sig_by_party:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f'duplicate_party_signature: party "{s.party_id}" has multiple signatures',
            )
        sig_by_party[s.party_id] = i
    for p in receipt.parties:
        if p.party_id not in sig_by_party:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f'missing_party_signature: party "{p.party_id}" has no signature',
            )

    # Canonical signable bytes
    try:
        signable = transaction_receipt_sign_bytes(receipt)
    except ValueError as e:
        return TransactionReceiptResult(valid=False, error_reason=f"signable_serialize: {e}")

    party_results: list[VerifyResult] = []
    for p in receipt.parties:
        # Proof bundle binding: agent_id and agent_pub_key must match.
        if p.proof_bundle.agent_id != p.agent_id:
            return TransactionReceiptResult(
                valid=False,
                error_reason=(
                    f'party_agent_id_mismatch: party "{p.party_id}" '
                    f'proof_bundle.agent_id="{p.proof_bundle.agent_id}" '
                    f'!= party.agent_id="{p.agent_id}"'
                ),
            )
        if not _hybrid_pub_key_equal(p.proof_bundle.agent_pub_key, p.agent_pub_key):
            return TransactionReceiptResult(
                valid=False,
                error_reason=(
                    f'party_agent_key_mismatch: party "{p.party_id}" '
                    f"proof_bundle.agent_pub_key != party.agent_pub_key"
                ),
            )

        # Verify party's proof bundle
        bundle_opts = VerifyOptions(now=now)
        r = verify_bundle(p.proof_bundle, bundle_opts)
        party_results.append(r)
        if not r.valid:
            return TransactionReceiptResult(
                valid=False,
                error_reason=(
                    f'party_bundle_invalid: party "{p.party_id}" '
                    f"status={r.identity_status} reason={r.error_reason}"
                ),
                party_results=party_results,
            )

        # Verify party signature over the canonical signable
        sig = receipt.party_signatures[sig_by_party[p.party_id]].signature
        sig_err = verify_both(signable, sig, p.agent_pub_key)
        if sig_err is not None:
            return TransactionReceiptResult(
                valid=False,
                error_reason=f'party_signature_invalid: party "{p.party_id}": {sig_err}',
                party_results=party_results,
            )

    return TransactionReceiptResult(valid=True, party_results=party_results)


# ----------------------------------------------------------------------
# v1.1 session cert cache (ROADMAP 2.3) streamed-turn verification
# ----------------------------------------------------------------------

@dataclass
class StreamedTurn:
    """The presentation-side inputs of one streamed turn: the fresh
    challenge the agent signed and the bindings it signed it under (SPEC
    §6.4.2). Presented values, distinct from the verifier-side
    expectations carried in ``StreamedVerifyOptions``."""

    challenge: bytes
    challenge_at: int
    challenge_sig: HybridSignature
    session_context: bytes = b""
    stream_id: bytes = b""
    stream_seq: int = 0


@dataclass
class StreamedVerifyOptions:
    """The verifier-side controls that apply to a streamed-turn
    presentation (SPEC §5.13).

    Deliberately NOT the full ``VerifyOptions``: a streamed turn
    re-verifies liveness and bindings, not the chain, so revocation,
    policy, constraint, audit, and anchor options have no field here and
    can never be passed and silently ignored. Callers who need fresh
    revocation or policy semantics — including high-value operations the
    spec directs to ``force_revocation_check`` — MUST run full
    ``verify_bundle`` instead.

    ``stream`` is a caller-owned SNAPSHOT: the verifier only reads it and
    never advances it. Two concurrent turns carrying distinct valid
    challenges and the same ``stream_seq`` will BOTH verify against the
    same snapshot. Concurrency-safe sequence enforcement is the caller's
    responsibility: atomically compare-and-advance your tracked last-seen
    sequence to ``turn.stream_seq`` when (and only when) verification
    succeeds, and build the snapshot from that tracked state.
    """

    # Must be present in token.granted_scope for the turn to be valid;
    # empty skips the check. The token stores the verified chain's
    # effective scope lex-sorted for exactly this check.
    required_scope: str = ""
    # Makes the per-turn challenge single-use: consulted (without
    # consuming) after the session token's HMAC authenticates the
    # presentation and before the per-turn hybrid challenge signature is
    # verified; atomically consumed after that signature verifies —
    # before the scope check. Store failures normalize to the canonical
    # unknown_challenge result. Typed loosely to avoid a module cycle;
    # see challenge_store.ChallengeStore.
    challenge_store: Optional[Any] = None
    # Verifier-side session binding; when set, the turn's presented
    # session_context must match byte-for-byte.
    session_context: bytes = b""
    # Verifier-side stream state snapshot (see class docstring).
    stream: Optional[StreamContext] = None
    # Clock override (unix seconds); None uses time.time().
    now: Optional[int] = None


def verify_streamed_turn_with_options(
    token: SessionToken,
    session_secret: bytes,
    turn: StreamedTurn,
    opts: Optional[StreamedVerifyOptions] = None,
) -> VerifyResult:
    """Options-object form of the streamed fast path (SPEC §5.13).

    Verifies one turn against a previously issued SessionToken and
    enforces the verifier-side controls in ``StreamedVerifyOptions`` —
    required scope against the token's cached effective scope, single-use
    challenges, and session/stream binding checks.

    ``opts`` MUST be a :class:`StreamedVerifyOptions` (or ``None``).
    Python annotations are not runtime-enforced, so this function checks:
    passing a full :class:`VerifyOptions` — whose revocation, policy,
    constraint, audit, and anchor fields do not apply to a token
    presentation — is rejected at runtime, fail-closed, rather than
    having a security-relevant option silently ignored. Run
    ``verify_bundle`` for those semantics.
    """
    import time

    if opts is None:
        opts = StreamedVerifyOptions()
    elif not isinstance(opts, StreamedVerifyOptions):
        # Fail closed on any other options type (VerifyOptions included):
        # a full-verifier option must never be accepted and ignored.
        return _invalid(
            "unsupported_option",
            f"streamed-turn verification takes StreamedVerifyOptions, got "
            f"{type(opts).__name__} — run verify_bundle for revocation/policy/"
            f"constraint semantics",
        )
    now = opts.now if opts.now is not None else int(time.time())

    # --- Token authenticity and validity window ---
    # Deliberately FIRST, before the challenge store is consulted: the
    # HMAC is a cheap authenticated pre-check that stops unauthenticated
    # callers from probing the challenge store. This is the documented
    # SPEC §5.13 order — it differs from §10, where no equivalent cheap
    # authenticator exists ahead of the store lookup.
    if token is None:
        return _invalid("nil_session_token", "session_token must not be nil")
    mac_err = verify_session_token_e(token, session_secret, now)
    if mac_err is not None:
        return _invalid("session_token_invalid", mac_err)

    # --- Basic structure ---
    if not turn.challenge:
        return _invalid("no_challenge", "streamed turn contains no challenge")

    # --- Session context validation (mirrors SPEC §10 step 2) ---
    if turn.session_context and len(turn.session_context) != 32:
        return _invalid(
            "invalid_session_context",
            f"session_context must be 32 bytes, got {len(turn.session_context)}",
        )
    if opts.session_context and len(opts.session_context) != 32:
        return _invalid(
            "invalid_session_context",
            f"verify option session_context must be 32 bytes, got {len(opts.session_context)}",
        )
    if opts.session_context:
        if not turn.session_context:
            return _invalid(
                "missing_session_context",
                "verifier requires a session-bound challenge but turn has no session_context",
            )
        if turn.session_context != opts.session_context:
            return _invalid(
                "session_context_mismatch",
                "turn session_context does not match verifier context",
            )
    elif turn.session_context:
        return _invalid(
            "session_context_unverifiable",
            "turn has session_context but verifier did not provide one",
        )

    # --- Single-use challenge: locate WITHOUT consuming ---
    # Before the per-turn hybrid challenge signature is verified, so a
    # forged turn cannot burn a pending challenge and unknown challenges
    # are rejected before the expensive signature check.
    if opts.challenge_store is not None:
        if not _challenge_store_allows(
            opts.challenge_store.validate, turn.challenge, opts.session_context, now
        ):
            return _invalid("unknown_challenge", UNKNOWN_CHALLENGE)

    # --- Stream binding validation (mirrors SPEC §10 step 3) ---
    if turn.stream_id and len(turn.stream_id) != 32:
        return _invalid(
            "invalid_stream_id",
            f"stream_id must be 32 bytes, got {len(turn.stream_id)}",
        )
    if not turn.stream_id and turn.stream_seq != 0:
        return _invalid("invalid_stream_seq", "stream_seq set without stream_id")
    if turn.stream_id and turn.stream_seq < 1:
        return _invalid(
            "invalid_stream_seq",
            f"stream_seq must be >=1, got {turn.stream_seq}",
        )
    if opts.stream is not None:
        if len(opts.stream.stream_id) != 32:
            return _invalid(
                "invalid_stream_id",
                f"verify option stream_id must be 32 bytes, got {len(opts.stream.stream_id)}",
            )
        if not turn.stream_id:
            return _invalid(
                "missing_stream_context",
                "verifier requires a stream-bound challenge but turn has no stream_id",
            )
        if turn.stream_id != opts.stream.stream_id:
            return _invalid(
                "stream_id_mismatch",
                "turn stream_id does not match verifier stream context",
            )
        expected = opts.stream.last_seen_seq + 1
        if turn.stream_seq <= opts.stream.last_seen_seq:
            return _invalid(
                "stream_seq_replay",
                f"stream_seq {turn.stream_seq} already seen (last={opts.stream.last_seen_seq})",
            )
        if turn.stream_seq != expected:
            return _invalid(
                "stream_seq_skip",
                f"stream_seq {turn.stream_seq} skips expected {expected}",
            )
    elif turn.stream_id:
        return _invalid(
            "stream_context_unverifiable",
            "turn has stream_id but verifier did not provide a stream context",
        )

    # --- Liveness (challenge freshness + hybrid signature) ---
    challenge_age = now - turn.challenge_at
    if challenge_age < 0 or challenge_age > CHALLENGE_WINDOW_SECONDS:
        return _invalid(
            "stale_challenge",
            f"challenge is {challenge_age} seconds old (max {CHALLENGE_WINDOW_SECONDS})",
        )
    sig_err = verify_challenge_signature_e(
        turn.challenge,
        turn.challenge_at,
        turn.challenge_sig,
        token.agent_pub_key,
        turn.session_context,
        turn.stream_id,
        turn.stream_seq,
    )
    if sig_err is not None:
        return _invalid(
            "bad_challenge_sig",
            f"challenge signature verification failed: {sig_err}",
        )

    # --- Single-use challenge: atomic consume ---
    # The signature has verified. Consume before the scope check so a
    # denied caller cannot probe authorization with one liveness proof.
    if opts.challenge_store is not None:
        if not _challenge_store_allows(
            opts.challenge_store.consume, turn.challenge, opts.session_context, now
        ):
            return _invalid("unknown_challenge", UNKNOWN_CHALLENGE)

    # --- Required scope against the token's cached effective scope ---
    if opts.required_scope and opts.required_scope not in token.granted_scope:
        return _fail_with_status(
            "scope_denied",
            f'required scope "{opts.required_scope}" not in session token granted scope',
        )

    return VerifyResult(
        valid=True,
        identity_status="authorized_agent",
        human_id=token.human_id,
        agent_id=token.agent_id,
        granted_scope=list(token.granted_scope),
    )


def verify_streamed_turn(
    token: SessionToken,
    session_secret: bytes,
    challenge: bytes,
    challenge_at: int,
    challenge_sig: HybridSignature,
    session_context: bytes = b"",
    stream_id: bytes = b"",
    stream_seq: int = 0,
    now: Optional[int] = None,
) -> VerifyResult:
    """Fast-path verifier for streamed turns that present a SessionToken in
    place of the full cert chain. Checks HMAC, validity window, challenge
    freshness, and hybrid challenge signature against token.agent_pub_key.
    The chain is NOT re-verified — that's the point of the token.

    .. deprecated::
        Presentation checks only — this form cannot enforce a required
        scope, single-use challenges, or verifier-side session/stream
        checks, so a token holder passes it for any protected action. Use
        :func:`verify_streamed_turn_with_options`. Retained for
        compatibility through the v1.0.0-* releases.
    """
    import time

    if now is None:
        now = int(time.time())
    if token is None:
        return _invalid("nil_session_token", "session_token must not be nil")
    mac_err = verify_session_token_e(token, session_secret, now)
    if mac_err is not None:
        return _invalid("session_token_invalid", mac_err)
    if not challenge:
        return _invalid("no_challenge", "streamed turn contains no challenge")
    if session_context and len(session_context) != 32:
        return _invalid(
            "invalid_session_context",
            f"session_context must be 32 bytes, got {len(session_context)}",
        )
    if stream_id and len(stream_id) != 32:
        return _invalid(
            "invalid_stream_id",
            f"stream_id must be 32 bytes, got {len(stream_id)}",
        )
    if stream_id and stream_seq < 1:
        return _invalid(
            "invalid_stream_seq",
            f"stream_seq must be >=1, got {stream_seq}",
        )
    challenge_age = now - challenge_at
    if challenge_age < 0 or challenge_age > CHALLENGE_WINDOW_SECONDS:
        return _invalid(
            "stale_challenge",
            f"challenge is {challenge_age} seconds old (max {CHALLENGE_WINDOW_SECONDS})",
        )
    sig_err = verify_challenge_signature_e(
        challenge,
        challenge_at,
        challenge_sig,
        token.agent_pub_key,
        session_context,
        stream_id,
        stream_seq,
    )
    if sig_err is not None:
        return _invalid(
            "bad_challenge_sig",
            f"challenge signature verification failed: {sig_err}",
        )
    return VerifyResult(
        valid=True,
        identity_status="authorized_agent",
        human_id=token.human_id,
        agent_id=token.agent_id,
        granted_scope=list(token.granted_scope),
    )
