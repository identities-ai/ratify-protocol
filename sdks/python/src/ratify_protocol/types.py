"""Ratify Protocol v1 — Python type definitions.

Mirrors the Go reference types at module root of
github.com/identities-ai/ratify-protocol. v1 uses hybrid cryptography:
every signed object carries a HybridSignature composed of one Ed25519 and
one ML-DSA-65 (FIPS 204) component. Both must verify for the signature to
be accepted.

Field names use snake_case to match the canonical JSON wire format directly.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Optional, Protocol, Tuple, runtime_checkable

from .canonical import canonical_int, to_binary64
from .canonical import wrap_json_nulls as _wrap_nulls


PROTOCOL_VERSION: int = 1

# NO_EXPIRY_SENTINEL is the expires_at value that means "no expiry (until
# revoked)": 4070908799 = 2099-12-31 23:59:59 UTC. DelegationCert.expires_at
# is a required int with no null representation, so open-ended delegations
# carry this sentinel in the signed bytes. Conformant implementations MUST
# treat a cert with expires_at == NO_EXPIRY_SENTINEL as "no expiry (until
# revoked)" in display and policy evaluation — NOT as a literal 2099 expiry.
# Verification is unchanged: the sentinel is a future timestamp, so the
# temporal check passes; revocation is the sole termination mechanism for
# such certs. See SPEC §5.7.
NO_EXPIRY_SENTINEL: int = 4070908799

# MaxDelegationChainDepth is the maximum number of certs in a delegation
# chain. The ceiling is a wire-determinism and denial-of-service bound, not
# cryptography (SPEC §5.1); raised from 3 to 8 in v1.0.0-alpha.16 for
# multi-hop agent topologies.
MAX_DELEGATION_CHAIN_DEPTH: int = 8
CHALLENGE_WINDOW_SECONDS: int = 300

# Input bounds (SPEC §5.1). Depth alone does not bound parsing or
# intersection work; these limits do. Violations route to the existing
# ``invalid`` status with a descriptive error_reason — no new status.
#
# MAX_PROOF_BUNDLE_BYTES bounds the encoded size of a ProofBundle. Wire
# decoders enforce it BEFORE parsing; an oversized payload is rejected
# without ever being parsed.
MAX_PROOF_BUNDLE_BYTES: int = 131072  # 128 KiB
# MAX_SCOPES_PER_CERT bounds len(DelegationCert.scope).
MAX_SCOPES_PER_CERT: int = 128
# MAX_CONSTRAINTS_PER_CERT bounds len(DelegationCert.constraints).
MAX_CONSTRAINTS_PER_CERT: int = 32
# MAX_SCOPE_LENGTH_BYTES bounds the UTF-8 byte length of a single scope.
MAX_SCOPE_LENGTH_BYTES: int = 256
# MAX_IDENTIFIER_LENGTH_BYTES bounds resource_path's resource_id in this
# release; future constraint types that name opaque identifiers adopt the
# same bound (SPEC §5.1).
MAX_IDENTIFIER_LENGTH_BYTES: int = 512
# MAX_AGENT_NAME_LENGTH_BYTES bounds AgentIdentity.name (UTF-8 bytes),
# enforced at construction (generate_agent). AgentIdentity is not part of any
# wire document this SDK decodes; implementations that do decode one (e.g.
# registries) enforce the same bound there.
MAX_AGENT_NAME_LENGTH_BYTES: int = 256
# MAX_JSON_NESTING_DEPTH bounds JSON container nesting in wire documents,
# enforced by the codec during parse.
MAX_JSON_NESTING_DEPTH: int = 16

ED25519_PUBLIC_KEY_SIZE: int = 32
ED25519_SIGNATURE_SIZE: int = 64
MLDSA65_PUBLIC_KEY_SIZE: int = 1952
MLDSA65_SIGNATURE_SIZE: int = 3309


def _f64(name: str, x: Any) -> float:
    """A float constraint field as the binary64 value Go's float64 holds, so
    100, 100.0, Decimal("100") and Fraction(100) sign identical bytes, and
    10**21 and 1e21 alike are written 1e+21. A non-number has no canonical
    form; it raises ValueError, which a verifier reports as a signature
    failure instead of raising."""
    try:
        v = to_binary64(x)
    except (ArithmeticError, TypeError, ValueError):
        v = None
    if v is None:
        raise ValueError(f"canonical JSON: constraint {name} must be a number")
    return v


def _point(pt: Any) -> list:
    """A polygon vertex as two binary64 values; anything else has no
    canonical form and raises ValueError like _f64."""
    if not isinstance(pt, (list, tuple)) or len(pt) != 2:
        raise ValueError("canonical JSON: constraint points must be number pairs")
    return [_f64("points", a) for a in pt]


@dataclass
class HybridPublicKey:
    """Ed25519 + ML-DSA-65 public key pair.

    Canonical JSON form (keys in lex order):
        {"ed25519":"<base64-32-bytes>","ml_dsa_65":"<base64-1952-bytes>"}
    """
    ed25519: bytes  # 32 bytes
    ml_dsa_65: bytes  # 1952 bytes


@dataclass
class HybridSignature:
    """Ed25519 + ML-DSA-65 signature pair over the same canonical bytes.

    Both components MUST verify for the signature to be accepted.
    """
    ed25519: bytes  # 64 bytes
    ml_dsa_65: bytes  # 3309 bytes


@dataclass
class HybridPrivateKey:
    """Both component private keys. Never serialized to the wire.

    - ed25519: 32-byte seed (cryptography's private_bytes_raw format)
    - ml_dsa_65: full ML-DSA-65 secret key (4032 bytes, pqcrypto format)
    """
    ed25519: bytes
    ml_dsa_65: bytes


@dataclass
class Anchor:
    """Optional external binding for higher-assurance identity."""
    type: str  # "email" | "enterprise_sso" | "government_id"
    provider: str
    reference: str
    verified_at: int


@dataclass
class HumanRoot:
    """Master identity for a human (or tenant admin)."""
    id: str  # hex(SHA-256(ed25519_pub || ml_dsa_65_pub)[:16])
    public_key: HybridPublicKey
    created_at: int
    anchors: Optional[list[Anchor]] = None


@dataclass
class AgentIdentity:
    """An AI agent's identity — hybrid keypair + metadata."""
    id: str
    public_key: HybridPublicKey
    name: str
    agent_type: str  # "zoom_bot", "voice_agent", "mcp_server", "custom"
    created_at: int


@dataclass
class Constraint:
    """First-class bound on when/where/how much an agent may exercise its
    scopes. `type` discriminates the kind; remaining fields are kind-specific.

    Wire format is a tagged JSON object. Unknown `type` values MUST be
    rejected by conformant verifiers (fail-closed semantics).

    Zero-valued fields are omitted from canonical JSON to match Go's
    `omitempty` behavior — see to_canonical_dict().
    """
    type: str  # "geo_circle" | "geo_polygon" | "geo_bbox" | "time_window"
               # | "max_speed_mps" | "max_amount" | "max_rate"
               # | "resource_path"

    # Geo.
    lat: float = 0.0
    lon: float = 0.0
    radius_m: float = 0.0
    points: list[list[float]] = field(default_factory=list)  # geo_polygon
    min_lat: float = 0.0
    min_lon: float = 0.0
    max_lat: float = 0.0
    max_lon: float = 0.0
    min_alt_m: float = 0.0
    max_alt_m: float = 0.0

    # Time window.
    start: str = ""  # "HH:MM"
    end: str = ""
    tz: str = ""  # IANA zone

    # Magnitude.
    max_mps: float = 0.0
    max_amount: float = 0.0
    currency: str = ""  # ISO 4217

    # Rate.
    count: int = 0
    window_s: int = 0

    # Resource-bound authority (SPEC §5.7.3). resource_id names the resource a
    # resource_path constraint binds to (opaque UTF-8, compared byte-for-byte);
    # path_prefix optionally narrows to a path at or below it under
    # segment-boundary matching. An absent (empty) path_prefix authorizes the
    # entire named resource — absence, never "", is that encoding.
    resource_id: str = ""
    path_prefix: str = ""

    # Extension-constraint parameters (SPEC §5.7.1). Permitted ONLY on
    # non-canonical constraint types, under the restricted value model
    # enforced by validate_params_value: null, bool, string, safe integer,
    # and arrays/objects of these. None means "no params" (the field is
    # omitted from canonical JSON); a JSON null *inside* params is a real
    # value and is preserved.
    params: Optional[dict] = None

    def to_canonical_dict(self) -> dict:
        """Return the canonical per-kind dict for this Constraint.

        Emits the `type` tag plus every field the Type requires — with zero
        values preserved. Fields irrelevant to this kind are omitted. This
        closes the v1 "zero-as-absence" ambiguity: a
        geo_circle at lat=0, lon=0 (equator / prime meridian) now
        serializes as {"type":"geo_circle","lat":0,"lon":0,"radius_m":R}
        instead of {"type":"geo_circle","radius_m":R}.

        Mirrors Go's Constraint.MarshalJSON and TS canonicalConstraintDict.
        """
        out: dict = {"type": self.type}
        if self.type == "geo_circle":
            out["lat"] = _f64("lat", self.lat)
            out["lon"] = _f64("lon", self.lon)
            out["radius_m"] = _f64("radius_m", self.radius_m)
        elif self.type == "geo_polygon":
            if not isinstance(self.points, (list, tuple)):
                raise ValueError("canonical JSON: constraint points must be a list of number pairs")
            out["points"] = [_point(pt) for pt in self.points]
        elif self.type == "geo_bbox":
            out["max_lat"] = _f64("max_lat", self.max_lat)
            out["max_lon"] = _f64("max_lon", self.max_lon)
            out["min_lat"] = _f64("min_lat", self.min_lat)
            out["min_lon"] = _f64("min_lon", self.min_lon)
            # Decided on the binary64 values, as Go decides on its float64s.
            max_alt, min_alt = _f64("max_alt_m", self.max_alt_m), _f64("min_alt_m", self.min_alt_m)
            if min_alt != 0.0 or max_alt != 0.0:
                out["max_alt_m"] = max_alt
                out["min_alt_m"] = min_alt
        elif self.type == "time_window":
            out["end"] = self.end
            out["start"] = self.start
            out["tz"] = self.tz
        elif self.type == "max_speed_mps":
            out["max_mps"] = _f64("max_mps", self.max_mps)
        elif self.type == "max_amount":
            out["currency"] = self.currency
            out["max_amount"] = _f64("max_amount", self.max_amount)
        elif self.type == "max_rate":
            out["count"] = canonical_int(self.count)
            out["window_s"] = canonical_int(self.window_s)
        elif self.type == "resource_path":
            # path_prefix is omitted when absent (SPEC §5.7.3): absence — not
            # "" — is the sole encoding of "entire resource". Every valid
            # prefix begins with "/", so "" can never be a meaningful value.
            if not self.resource_id:
                raise ValueError(
                    "resource_path constraint requires a non-empty resource_id"
                )
            out["resource_id"] = self.resource_id
            if self.path_prefix:
                out["path_prefix"] = self.path_prefix
        else:
            # Extension kind (SPEC §5.7.1): emit the tag plus params when
            # present. A JSON null inside params is preserved via _wrap_nulls
            # (canonical_json otherwise drops None as omitempty). Values
            # outside the restricted model are validated at encode/issue time,
            # not here. A verifier with no registered evaluator returns
            # constraint_unknown on this shape.
            if self.params is not None:
                out["params"] = _wrap_nulls(self.params)
        return out


@dataclass
class VerifierContext:
    """Application-supplied inputs for evaluating first-class constraints.

    A cert bearing a constraint whose required context field is absent will
    be rejected with `constraint_unverifiable` (fail-closed).
    """
    # Location — required by geo_circle, geo_polygon, geo_bbox.
    current_lat: Optional[float] = None
    current_lon: Optional[float] = None
    current_alt_m: Optional[float] = None

    # Velocity — required by max_speed_mps.
    current_speed_mps: Optional[float] = None

    # Transaction — required by max_amount.
    requested_amount: Optional[float] = None
    requested_currency: Optional[str] = None

    # Rate counter — required by max_rate. (cert_id, window_s) -> count. A
    # negative return means the count is unavailable; max_rate then fails
    # closed with constraint_unverifiable.
    invocations_in_window: Optional[Callable[[str, int], int]] = None

    # Resource — required by resource_path (SPEC §5.16). requested_resource_id
    # is compared byte-exactly against the constraint's resource_id;
    # requested_path follows the logical path model of §5.7.3. Callers MUST
    # apply every decoding and normalization step (URL decoding, Unicode NFC,
    # case folding, separator conversion) BEFORE populating these; the
    # verifier never transforms them. has_resource must be True for
    # resource_path to evaluate; False causes constraint_unverifiable. When
    # True, requested_resource_id must be non-empty.
    requested_resource_id: str = ""
    requested_path: str = ""
    has_resource: bool = False


@dataclass
class DelegationCert:
    """Signed authorization from a principal to an agent.

    `scope` answers *what* the agent may do; `constraints` answer *where /
    when / how much* — first-class bounds evaluated at verify time against
    a caller-supplied VerifierContext.

    The signature is hybrid; both component signatures must verify
    independently against the IssuerPubKey for the cert to be accepted.
    """
    cert_id: str
    version: int  # = PROTOCOL_VERSION
    issuer_id: str
    issuer_pub_key: HybridPublicKey
    subject_id: str
    subject_pub_key: HybridPublicKey
    scope: list[str]
    # Always present in canonical JSON as `[]` when empty — never absent.
    constraints: list[Constraint] = field(default_factory=list)
    issued_at: int = 0
    expires_at: int = 0
    signature: HybridSignature = field(default_factory=lambda: HybridSignature(ed25519=b"", ml_dsa_65=b""))

    def is_no_expiry(self) -> bool:
        """True if the cert carries NO_EXPIRY_SENTINEL, meaning "no expiry
        (until revoked)".

        Callers rendering expiry to users or applying lifetime policy caps
        MUST branch on this rather than treating the sentinel as a real
        2099 timestamp.
        """
        return self.expires_at == NO_EXPIRY_SENTINEL


@dataclass
class ProofBundle:
    """Proof an agent presents to a verifier.

    Used symmetrically in human-agent and agent-agent flows. v1.1 optional
    stream binding: when ``stream_id`` and ``stream_seq`` are both set, the
    bundle is "stream-bound" — it belongs to an ordered sequence of
    interactions sharing a stream_id. Both are signed into the challenge
    bytes (SPEC §6.4.2).
    """
    agent_id: str
    agent_pub_key: HybridPublicKey
    delegations: list[DelegationCert]  # [leaf, ..., root]
    challenge: bytes  # 32 random bytes
    challenge_at: int
    challenge_sig: HybridSignature
    session_context: bytes = b""  # optional 32-byte verifier/session binding
    stream_id: bytes = b""        # optional 32-byte v1.1 stream identifier
    stream_seq: int = 0           # optional monotonic sequence (>=1 when stream_id set)


IdentityStatus = Literal[
    "verified_human",
    "authorized_agent",
    "expired",
    "revoked",
    "scope_denied",
    "constraint_denied",
    "constraint_unverifiable",
    "constraint_unknown",
    "delegation_not_authorized",
    # invalid_scope: a cert in the chain grants a scope that is not canonical,
    # not a wildcard, and not a `custom:` extension (SPEC §9). Fail-closed —
    # vocabulary outside the protocol is rejected as malformed rather than
    # silently intersected.
    "invalid_scope",
    "invalid",
    "unauthorized",
]


@dataclass
class VerifyResult:
    """Deterministic output of verify_bundle(). Always check `valid` first."""
    valid: bool
    identity_status: IdentityStatus
    human_id: str = ""
    agent_id: str = ""
    agent_name: str = ""
    agent_type: str = ""
    granted_scope: list[str] = field(default_factory=list)
    error_reason: str = ""
    # SPEC §17.8 — resolved external-identity binding for human_id, populated
    # when an AnchorResolver is configured. None when no resolver is set.
    anchor: Optional["Anchor"] = None


@dataclass
class RevocationList:
    """Signed list of revoked cert IDs, served by the issuer."""
    issuer_id: str
    updated_at: int
    revoked_certs: list[str]
    signature: HybridSignature


@dataclass
class RevocationPush:
    """v1.1 signed push notification of newly revoked cert IDs."""
    issuer_id: str
    seq_no: int
    entries: list[str]
    pushed_at: int
    signature: HybridSignature = field(default_factory=lambda: HybridSignature(ed25519=b"", ml_dsa_65=b""))


@dataclass
class WitnessEntry:
    """v1.1 element in a hash-chain append-only witness log."""
    prev_hash: bytes    # 32 bytes; zeros for genesis
    entry_data: bytes
    timestamp: int
    witness_id: str
    signature: HybridSignature = field(default_factory=lambda: HybridSignature(ed25519=b"", ml_dsa_65=b""))


KeyRotationReason = Literal[
    "routine",
    "compromise_suspected",
    "device_lost",
    "recovery",
    "other",
]


@dataclass
class KeyRotationStatement:
    """Signed continuity statement from an old root key to a new root key."""
    version: int
    old_id: str
    old_pub_key: HybridPublicKey
    new_id: str
    new_pub_key: HybridPublicKey
    rotated_at: int
    reason: KeyRotationReason
    signature_old: HybridSignature = field(default_factory=lambda: HybridSignature(ed25519=b"", ml_dsa_65=b""))
    signature_new: HybridSignature = field(default_factory=lambda: HybridSignature(ed25519=b"", ml_dsa_65=b""))


@dataclass
class SessionToken:
    """v1.1 verifier-issued credential that caches a verified chain.

    MAC = HMAC-SHA256(session_secret, session_token_sign_bytes(token)). The
    session_secret is private to the verifier and never leaves its trust
    boundary. Streamed turns present this token plus a fresh challenge
    signature; the verifier checks the MAC and challenge sig without
    re-verifying the chain.
    """
    version: int
    session_id: str
    agent_id: str
    agent_pub_key: HybridPublicKey
    human_id: str
    granted_scope: list[str]  # sorted lex
    issued_at: int
    valid_until: int
    chain_hash: bytes  # 32 bytes — SHA-256 over concatenated delegation sign bytes
    mac: bytes         # 32 bytes — HMAC-SHA256 over canonical signable bytes


@dataclass
class ReceiptParty:
    """A party in a TransactionReceipt with its proof of authority."""
    party_id: str
    role: str
    agent_id: str
    agent_pub_key: HybridPublicKey
    proof_bundle: ProofBundle


@dataclass
class ReceiptPartySignature:
    """One party's hybrid signature over the canonical receipt signable."""
    party_id: str
    signature: HybridSignature


@dataclass
class TransactionReceipt:
    """v1.1 atomic multi-party receipt binding terms to agent identities."""
    version: int  # = PROTOCOL_VERSION
    transaction_id: str
    created_at: int
    terms_schema_uri: str
    terms_canonical_json: bytes
    parties: list[ReceiptParty]
    party_signatures: list[ReceiptPartySignature] = field(default_factory=list)


@dataclass
class TransactionReceiptResult:
    """Outcome of verify_transaction_receipt(). Always check `valid` first."""
    valid: bool
    error_reason: str = ""
    party_results: list[VerifyResult] = field(default_factory=list)


@dataclass
class StreamContext:
    """Verifier state tracked per stream_id for v1.1 stream-bound bundles.

    ``last_seen_seq`` is the highest sequence number the verifier has already
    accepted for ``stream_id``; zero means no turns accepted yet, so the
    first valid bundle must carry ``stream_seq == 1``.
    """
    stream_id: bytes
    last_seen_seq: int = 0


@runtime_checkable
class RevocationProvider(Protocol):
    """Pluggable provider for revocation state (SPEC §17.1).

    Implementations MUST return ``(is_revoked, error_message_or_None)``. A
    non-None error string fails the bundle fail-closed as ``revocation_error``;
    SDKs MUST NOT treat a lookup failure as "not revoked." On the verifier's
    hot path — implementations SHOULD be O(1) (bloom filter, in-memory cache,
    or local push-sync), never a synchronous network round-trip per call.
    """
    def is_revoked(self, cert_id: str) -> Tuple[bool, Optional[str]]: ...


@runtime_checkable
class PolicyProvider(Protocol):
    """Pluggable evaluator for verifier-local policy (SPEC §17.2).

    Evaluated AFTER all cryptographic, temporal, revocation, constraint, and
    scope-intersection checks pass. Returns ``(allow, error_message_or_None)``:
    ``(False, None)`` denies with ``scope_denied``; a non-None error fails
    closed as ``policy_error``.
    """
    def evaluate_policy(self, bundle: Any, context: Optional["VerifierContext"]) -> Tuple[bool, Optional[str]]: ...


@runtime_checkable
class AuditProvider(Protocol):
    """Pluggable audit-receipt persistence (SPEC §17.3).

    Invoked on every ``verify_bundle`` call (success AND failure). Errors are
    swallowed by the verifier — auditing MUST NOT alter the verdict. SDKs MAY
    surface provider exceptions via a separate diagnostic channel.
    """
    def log_verification(self, result: "VerifyResult", bundle: Any) -> None: ...


@runtime_checkable
class ConstraintEvaluator(Protocol):
    """Pluggable evaluator for extension constraint types (SPEC §17.7).

    Built-in types (geo_*, time_window, max_*) are evaluated by the SDK
    directly; the registry is only consulted for types the SDK does not
    natively understand. Return ``(True, None)`` to allow,
    ``(False, "<reason>")`` to deny with ``constraint_denied``, or
    ``(False, "constraint_unverifiable: ...")`` to route to
    ``constraint_unverifiable``. Raising is treated as a deny.
    """
    def evaluate(
        self,
        constraint: Any,
        cert_id: str,
        context: Optional["VerifierContext"],
        now_unix: int,
    ) -> Tuple[bool, Optional[str]]: ...


@runtime_checkable
class AnchorResolver(Protocol):
    """Resolves a verified ``human_id`` to its external-identity binding
    (SPEC §17.8). Errors are non-fatal — the verifier silently leaves
    ``VerifyResult.anchor`` ``None`` and continues.
    """
    def resolve_anchor(self, human_id: str) -> Optional["Anchor"]: ...


@dataclass
class PolicyVerdict:
    """HMAC-bound cached policy decision (SPEC §17.6).

    Issued by a commercial policy backend with a private ``policy_secret``,
    verified locally by the verifier — letting subsequent calls within
    ``valid_until`` accept the cached allow/deny without re-calling the
    backend. ``context_hash`` is the SHA-256 of the canonical
    VerifierContext, computed via :func:`crypto.verifier_context_hash`.
    """
    version: int
    verdict_id: str
    agent_id: str
    scope: str
    allow: bool
    context_hash: bytes
    issued_at: int
    valid_until: int
    mac: bytes


@dataclass
class VerificationReceipt:
    """Verifier-signed attestation that a specific ProofBundle was verified
    at a specific moment with a specific outcome (SPEC §17.5).

    Receipts chain by ``prev_hash`` (SHA-256 of the previous receipt's
    canonical signable bytes) so a missing or backdated entry is detectable.
    Genesis uses 32 zero bytes.
    """
    version: int
    verifier_id: str
    verifier_pub: HybridPublicKey
    bundle_hash: bytes
    decision: str
    human_id: str
    agent_id: str
    granted_scope: list[str]
    error_reason: str
    verified_at: int
    prev_hash: bytes
    signature: HybridSignature


@dataclass
class VerifyOptions:
    """Configures verify_bundle() beyond cryptographic basics."""
    required_scope: str = ""
    # Legacy v1 revocation closure.
    # DEPRECATED: Use ``revocation`` (SPEC §17.1) instead. The closure has no
    # way to surface lookup failures; ``revocation`` returns
    # ``(bool, error_or_None)`` and fails closed on error. Slated for removal
    # in v1.0.0-beta.1. When both fields are set, ``revocation`` wins.
    is_revoked: Optional[Callable[[str], bool]] = None
    # Pluggable revocation provider (SPEC §17.1). Takes precedence over
    # ``is_revoked``. A provider error fails the bundle as ``revocation_error``.
    revocation: Optional[RevocationProvider] = None
    # Force a fresh revocation check for high-stakes endpoints. The SDK cannot
    # fetch revocation state itself; callers must provide is_revoked or a
    # revocation provider when true.
    force_revocation_check: bool = False
    now: Optional[int] = None  # unix seconds; None = time.time()
    # Optional verifier-reconstructed 32-byte v1.1 session context.
    session_context: bytes = b""
    # Optional verifier-tracked v1.1 stream context. When set, bundles MUST
    # carry stream_id matching stream.stream_id and stream_seq equal to
    # stream.last_seen_seq+1.
    stream: Optional[StreamContext] = None
    # Application inputs for evaluating first-class constraints. Zero value
    # is fine for certs with no constraints; constraint-bearing certs fail
    # closed if required context is missing.
    context: Optional[VerifierContext] = None
    # Advanced verifier-local policy evaluator (SPEC §17.2). Evaluated after
    # all cryptographic checks pass; deny → scope_denied; error → policy_error.
    policy: Optional[PolicyProvider] = None
    # Audit-receipt persistence hook (SPEC §17.3). Invoked on every Verify
    # (success AND failure). Provider errors are swallowed — auditing cannot
    # alter the verdict.
    audit: Optional[AuditProvider] = None
    # SPEC §17.7 — per-Verify registry of extension constraint evaluators.
    # Built-in types are evaluated directly; unknown types fall through to
    # the registry; types without an evaluator fail closed with
    # ``constraint_unknown``.
    constraint_evaluators: Optional[dict] = None
    # SPEC §17.6 — fast-path cached policy decision. When present and valid,
    # the verifier skips the live ``policy`` hook. Stale verdicts fall back.
    policy_verdict: Optional["PolicyVerdict"] = None
    # HMAC secret used to verify ``policy_verdict.mac``.
    policy_secret: Optional[bytes] = None
    # SPEC §17.8 — anchor resolver. When set on a Valid=true verification,
    # the verifier populates ``VerifyResult.anchor`` with the human_id's
    # external-identity binding. Resolver errors are non-fatal.
    anchor_resolver: Optional[AnchorResolver] = None
    # SPEC §10 — single-use tracking for verifier-issued challenges. When
    # set, the store is consulted (without consuming) before any signature
    # work, and the challenge is atomically consumed after the structural,
    # chain, and challenge-signature checks pass — before authorization
    # evaluation. A forged or malformed presentation never consumes a
    # challenge; a cryptographically valid presentation does, even if
    # authorization is subsequently denied. When a store is in use,
    # constraint evaluation is deferred until after consumption. The
    # store's session binding is checked against ``session_context``.
    # Typed loosely to avoid a module cycle; see challenge_store.ChallengeStore.
    challenge_store: Optional[Any] = None
