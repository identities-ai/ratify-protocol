//! Canonical JSON serialization per Ratify Protocol SPEC §6.
//!
//! Every implementation MUST produce byte-identical output for the same
//! input or signatures will not verify across languages.
//!
//! Rules:
//!   - Object members in lex order (byte order on UTF-8), RECURSIVELY.
//!   - No whitespace between tokens. No trailing newline.
//!   - UTF-8 encoding.
//!   - Integers as shortest decimal.
//!   - Byte arrays as base64-standard strings with padding.
//!   - '<', '>', '&' pass through unmodified.
//!   - U+2028 / U+2029 escape as \\u2028 / \\u2029 (matches Go behavior).
//!   - Minimum string escaping per RFC 8259.

#[cfg(not(feature = "std"))]
use alloc::{format, string::String, string::ToString, vec::Vec};

use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Canonical JSON-encode a serde_json::Value.
///
/// Available with the `std` feature only (requires `serde_json`).
///
/// Fails, as Go's encoder does, when the output would carry an integer
/// beyond the safe-integer range (SPEC §6.2); see [`check_integer_domain`].
#[cfg(feature = "std")]
pub fn canonical_json(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    encode_value(value, &mut out);
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

/// Largest integer a double-precision JSON parser holds exactly: 2^53-1.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Refuse canonical JSON that carries an integer token beyond
/// [-(2^53-1), 2^53-1] (SPEC §6.2). A whole-number f64 from 2^53 up to 1e21
/// is written as such a token; strict wire decoders reject it, and Go's
/// encoder refuses to produce it, so every signable built here is checked
/// the same way. Numbers with a fraction or exponent pass. `json` must be
/// output of this module's encoders (valid JSON).
pub fn check_integer_domain(json: &str) -> Result<(), String> {
    let b = json.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                // Skip the string, honouring backslash escapes.
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < b.len() && matches!(b[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                    i += 1;
                }
                let token = &json[start..i];
                if !token.contains(['.', 'e', 'E']) {
                    let ok = token.parse::<i64>().is_ok_and(|v| (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v));
                    if !ok {
                        return Err(format!(
                            "canonical JSON: integer {} outside the safe-integer range [-(2^53-1), 2^53-1]",
                            token
                        ));
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

#[cfg(feature = "std")]
fn encode_value(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&encode_number(n)),
        Value::String(s) => encode_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_value(item, out);
            }
            out.push(']');
        }
        Value::Object(obj) => {
            // Collect keys and sort lex-order.
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            out.push('{');
            let mut first = true;
            for k in keys {
                let val = &obj[k];
                // Skip nulls — matches Go's omitempty for optional fields.
                if val.is_null() {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                encode_string(k, out);
                out.push(':');
                encode_value(val, out);
                first = false;
            }
            out.push('}');
        }
    }
}

// encode_number reproduces the Go / TS / Python policy: integers and
// integer-valued floats serialize as shortest decimal integer (no "500.0"),
// non-integer floats serialize via their default textual representation.
// Without this, serde_json's f64 default emits "500.0" where the other
// implementations emit "500", breaking cross-SDK byte identicality.
#[cfg(feature = "std")]
fn encode_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    if let Some(f) = n.as_f64() {
        if f.is_finite() {
            return es_number(f);
        }
        return f.to_string();
    }
    n.to_string()
}

fn encode_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            // Everything else passes through unmodified (NO HTML escape).
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Standard base64 encode with padding.
pub fn base64_std_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Standard base64 decode.
pub fn base64_std_decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(s)
}

/// Lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

/// Lower- or upper-case hex.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
    hex::decode(s)
}

// ---------------------------------------------------------------------------
// Low-level canonical-JSON helpers (no serde_json::Value intermediary)
//
// These write directly into a &mut String and are the building blocks for
// the no_std signing-bytes functions in crypto.rs and receipts.rs.
// ---------------------------------------------------------------------------

/// Write a canonical-JSON string (with escaping) into `out`.
pub fn encode_str(s: &str, out: &mut String) {
    encode_string(s, out);
}

/// Write a canonical-JSON i64 (shortest decimal) into `out`.
pub fn encode_i64(n: i64, out: &mut String) {
    out.push_str(&n.to_string());
}

/// Write a canonical-JSON i32 into `out`.
pub fn encode_i32(n: i32, out: &mut String) {
    out.push_str(&n.to_string());
}

/// Write a canonical-JSON f64 following the Ratify integer-valued rule:
/// whole-number f64s emit as shortest decimal integer; others as-is.
pub fn encode_f64(n: f64, out: &mut String) {
    if n.is_finite() {
        out.push_str(&es_number(n));
    } else {
        out.push_str(&n.to_string());
    }
}

/// RFC 8785 number form (SPEC §6.1): ECMAScript Number::toString of the
/// shortest round-trip digits, the form Go and TypeScript produce. Rust's
/// Display never uses an exponent, so 1e-7 used to be written 0.0000001 and
/// a cert carrying such a constraint value failed signature checks in the
/// other SDKs. Negative zero is written as 0. `n` must be finite.
pub fn es_number(n: f64) -> String {
    if n == 0.0 {
        return "0".to_string();
    }
    // LowerExp without a precision gives the shortest round-trip digit
    // count, for example "1.2345e-7" or "1e2". When two strings of that
    // length both round-trip (the value sits exactly between them),
    // ECMAScript takes the one closest to the value, ties to even; Rust's
    // shortest printer can pick the other. Re-rounding to that many
    // significant digits with an explicit precision is exact and
    // round-half-even, which selects the ECMAScript string.
    let shortest = format!("{:e}", n.abs());
    let sig = shortest
        .split_once('e')
        .expect("LowerExp has an exponent")
        .0
        .chars()
        .filter(|c| *c != '.')
        .count();
    let rounded = format!("{:.*e}", sig - 1, n.abs());
    // Next to a power of two the round-trip interval is lopsided, and the
    // nearest decimal of that length can fall outside it. ECMAScript only
    // chooses among strings that round-trip, so keep the shortest printer's
    // string in that case.
    let sci = if rounded.parse::<f64>() == Ok(n.abs()) {
        rounded
    } else {
        shortest
    };
    let (mantissa, exp) = sci.split_once('e').expect("LowerExp has an exponent");
    let exp: i32 = exp.parse().expect("LowerExp exponent is an integer");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0').to_string();
    let k = digits.len() as i32;
    let point = exp + 1; // value = 0.<digits> x 10^point
    let body = if k <= point && point <= 21 {
        format!("{}{}", digits, "0".repeat((point - k) as usize))
    } else if 0 < point && point <= 21 {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    } else if -6 < point && point <= 0 {
        format!("0.{}{}", "0".repeat((-point) as usize), digits)
    } else {
        let e = point - 1;
        let m = if k > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits.clone()
        };
        format!("{}e{}{}", m, if e >= 0 { "+" } else { "-" }, e.abs())
    };
    if n < 0.0 {
        format!("-{}", body)
    } else {
        body
    }
}

/// Write a canonical-JSON bool into `out`.
pub fn encode_bool(b: bool, out: &mut String) {
    out.push_str(if b { "true" } else { "false" });
}

/// Write a base64-standard-encoded byte slice as a canonical-JSON string.
pub fn encode_bytes_b64(b: &[u8], out: &mut String) {
    let s = base64_std_encode(b);
    encode_string(&s, out);
}

/// Write a canonical-JSON array of strings into `out`.
pub fn encode_str_array(arr: &[String], out: &mut String) {
    out.push('[');
    for (i, s) in arr.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        encode_string(s, out);
    }
    out.push(']');
}

/// Write a canonical-JSON array of [f64; 2] pairs (geo polygon points).
pub fn encode_points_array(pts: &[[f64; 2]], out: &mut String) {
    out.push('[');
    for (i, pt) in pts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        encode_f64(pt[0], out);
        out.push(',');
        encode_f64(pt[1], out);
        out.push(']');
    }
    out.push(']');
}

/// Write a canonical Constraint object into `out`, matching the per-kind
/// shape emitted by Constraint's Serialize impl (alphabetical keys).
pub fn encode_constraint(c: &crate::types::Constraint, out: &mut String) {
    match c.kind.as_str() {
        "geo_circle" => {
            // keys: lat, lon, radius_m, type
            out.push('{');
            out.push_str("\"lat\":");  encode_f64(c.lat, out);
            out.push_str(",\"lon\":");  encode_f64(c.lon, out);
            out.push_str(",\"radius_m\":");  encode_f64(c.radius_m, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        "geo_polygon" => {
            // keys: points, type
            out.push('{');
            out.push_str("\"points\":");  encode_points_array(&c.points, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        "geo_bbox" => {
            // base keys: max_lat, max_lon, min_lat, min_lon, type
            // optional altitude keys (alphabetical insert): max_alt_m < max_lat, min_alt_m < min_lat
            out.push('{');
            let has_alt = c.min_alt_m != 0.0 || c.max_alt_m != 0.0;
            if has_alt {
                out.push_str("\"max_alt_m\":");  encode_f64(c.max_alt_m, out);
                out.push(',');
            }
            out.push_str("\"max_lat\":");  encode_f64(c.max_lat, out);
            out.push_str(",\"max_lon\":");  encode_f64(c.max_lon, out);
            if has_alt {
                out.push_str(",\"min_alt_m\":");  encode_f64(c.min_alt_m, out);
            }
            out.push_str(",\"min_lat\":");  encode_f64(c.min_lat, out);
            out.push_str(",\"min_lon\":");  encode_f64(c.min_lon, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        "time_window" => {
            // keys: end, start, type, tz
            out.push('{');
            out.push_str("\"end\":");  encode_string(&c.end, out);
            out.push_str(",\"start\":");  encode_string(&c.start, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push_str(",\"tz\":");  encode_string(&c.tz, out);
            out.push('}');
        }
        "max_speed_mps" => {
            // keys: max_mps, type
            out.push('{');
            out.push_str("\"max_mps\":");  encode_f64(c.max_mps, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        "max_amount" => {
            // keys: currency, max_amount, type
            out.push('{');
            out.push_str("\"currency\":");  encode_string(&c.currency, out);
            out.push_str(",\"max_amount\":");  encode_f64(c.max_amount, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        "max_rate" => {
            // keys: count, type, window_s
            out.push('{');
            out.push_str("\"count\":");  encode_i64(c.count, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push_str(",\"window_s\":");  encode_i64(c.window_s, out);
            out.push('}');
        }
        "resource_path" => {
            // keys: path_prefix (only when present), resource_id, type.
            out.push('{');
            if let Some(prefix) = &c.path_prefix {
                out.push_str("\"path_prefix\":");  encode_string(prefix, out);
                out.push(',');
            }
            out.push_str("\"resource_id\":");  encode_string(&c.resource_id, out);
            out.push_str(",\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
        // Extension kind: emit params (when present) plus the type tag,
        // matching the Serialize impl. "params" sorts before "type".
        _ => {
            out.push('{');
            if let Some(params) = &c.params {
                out.push_str("\"params\":");  encode_params_object(params, out);
                out.push(',');
            }
            out.push_str("\"type\":");  encode_string(&c.kind, out);
            out.push('}');
        }
    }
}

/// Write a canonical `params` object (SPEC §5.7.1). Keys are held in a
/// `BTreeMap` so iteration is byte-lex order (RFC 8785) with no extra sort.
pub fn encode_params_object(
    map: &alloc::collections::BTreeMap<String, crate::types::ParamsValue>,
    out: &mut String,
) {
    out.push('{');
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        encode_string(k, out);
        out.push(':');
        encode_params_value(v, out);
    }
    out.push('}');
}

/// Write a canonical `params` value under the restricted value model.
pub fn encode_params_value(v: &crate::types::ParamsValue, out: &mut String) {
    use crate::types::ParamsValue;
    match v {
        ParamsValue::Null => out.push_str("null"),
        ParamsValue::Bool(b) => encode_bool(*b, out),
        ParamsValue::Int(n) => encode_i64(*n, out),
        ParamsValue::Str(s) => encode_string(s, out),
        ParamsValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_params_value(item, out);
            }
            out.push(']');
        }
        ParamsValue::Object(map) => encode_params_object(map, out),
    }
}

/// Write a canonical-JSON array of Constraint objects.
pub fn encode_constraints(cs: &[crate::types::Constraint], out: &mut String) {
    out.push('[');
    for (i, c) in cs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        encode_constraint(c, out);
    }
    out.push(']');
}

/// Write a canonical HybridPublicKey object: `{"ed25519":"...","ml_dsa_65":"..."}`.
/// Keys are already in lex order: "ed25519" < "ml_dsa_65".
pub fn encode_hybrid_pub_key(pk: &crate::types::HybridPublicKey, out: &mut String) {
    out.push('{');
    out.push_str("\"ed25519\":");  encode_bytes_b64(&pk.ed25519, out);
    out.push_str(",\"ml_dsa_65\":");  encode_bytes_b64(&pk.ml_dsa_65, out);
    out.push('}');
}

/// Write a canonical HybridSignature object: `{"ed25519":"...","ml_dsa_65":"..."}`.
pub fn encode_hybrid_sig(sig: &crate::types::HybridSignature, out: &mut String) {
    out.push('{');
    out.push_str("\"ed25519\":");  encode_bytes_b64(&sig.ed25519, out);
    out.push_str(",\"ml_dsa_65\":");  encode_bytes_b64(&sig.ml_dsa_65, out);
    out.push('}');
}

/// serde helper to (de)serialize Vec<u8> as base64-standard strings.
pub mod base64_bytes {
    #[cfg(not(feature = "std"))]
    use alloc::{format, string::String, vec::Vec};
    use super::{base64_std_decode, base64_std_encode};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64_std_encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        base64_std_decode(&s).map_err(|e| D::Error::custom(format!("base64 decode: {e}")))
    }
}

/// Serde guards for JSON integer wire fields (SPEC §6.2), applied with
/// `#[serde(deserialize_with = ..., serialize_with = ...)]` on the int64
/// wire fields.
///
/// The interoperable integer domain is the IEEE-754 safe-integer range
/// [-(2^53-1), 2^53-1]: binary signable representations use 64-bit fields,
/// but a JSON integer outside that range does not survive a
/// double-precision JSON parser, so strict wire acceptance rejects it on
/// the way in and guarded wire serialization refuses to emit it on the
/// way out. Note the boundary being guarded: callers can still construct
/// structs with out-of-domain values directly, and the infallible
/// sign-byte helpers keep their API — the guarantee is that such values
/// never become conforming transport documents, not that they cannot
/// exist in memory.
pub mod wire_int {
    use serde::{de::Error as DeError, ser::Error as SerError, Deserialize, Deserializer, Serializer};

    /// Largest integer exactly representable in an IEEE-754 double: 2^53-1.
    pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

    /// True iff `v` lies in the interoperable JSON integer domain.
    pub fn in_domain(v: i64) -> bool {
        (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = i64::deserialize(deserializer)?;
        if !in_domain(v) {
            return Err(D::Error::custom(
                "integer outside the safe-integer range [-(2^53-1), 2^53-1]",
            ));
        }
        Ok(v)
    }

    /// Encoder side of the same rule: a serializer must never emit an
    /// integer that strict wire decoders reject.
    pub fn serialize<S>(v: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !in_domain(*v) {
            return Err(S::Error::custom(
                "integer outside the safe-integer range [-(2^53-1), 2^53-1]",
            ));
        }
        serializer.serialize_i64(*v)
    }
}

#[cfg(test)]
mod es_number_tests {
    use super::{canonical_json, check_integer_domain, es_number};

    // RFC 8785 number form (SPEC §6.1): what ECMAScript String(value) gives,
    // and what Go and TypeScript sign. Any other string breaks signatures
    // across SDKs.
    // Canonical JSON may not carry an integer beyond 2^53-1 (SPEC §6.2). A
    // whole-number f64 from 2^53 up to 1e21 prints as one, so Go refuses to
    // encode it; this SDK used to sign it, and such a cert verified here but
    // failed in Go.
    #[test]
    fn refuses_integers_beyond_safe_range() {
        let ok = |s: &str| check_integer_domain(s).is_ok();
        assert!(ok(r#"{"n":9007199254740991}"#));
        assert!(ok(r#"{"n":-9007199254740991}"#));
        assert!(ok(r#"{"n":1e+21,"m":1.5e+300,"f":1608882928643910.2}"#));
        assert!(ok(r#"{"s":"10000000000000000 \" 99999999999999999"}"#));
        assert!(!ok(r#"{"n":9007199254740992}"#));
        assert!(!ok(r#"{"n":-9007199254740992}"#));
        assert!(!ok(r#"[1,99999999999999999999999]"#));
        assert_eq!(
            check_integer_domain(&format!("{{\"max_amount\":{}}}", es_number(1e16))).unwrap_err(),
            "canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]"
        );
        let v: serde_json::Value = serde_json::from_str(r#"{"n":1e16}"#).unwrap();
        assert!(canonical_json(&v).is_err());
        let v: serde_json::Value = serde_json::from_str(r#"{"n":1e21}"#).unwrap();
        assert_eq!(canonical_json(&v).unwrap(), br#"{"n":1e+21}"#);
    }

    #[test]
    // 1608882928643910.25 is exactly representable (spacing 0.25 at this size).
    #[allow(clippy::excessive_precision)]
    fn matches_ecmascript_number_to_string() {
        let cases: &[(f64, &str)] = &[
            (1e-5, "0.00001"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"), // Display gives 0.0000001
            (-1e-7, "-1e-7"),
            (2.5e-7, "2.5e-7"),
            (123.456, "123.456"),
            (100.0, "100"),
            (1e15, "1000000000000000"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (5e-324, "5e-324"),
            (-0.0, "0"),
            // Halfway between two 17-digit strings that both round-trip:
            // ECMAScript takes the even one.
            (1608882928643910.25, "1608882928643910.2"),
        ];
        for (v, want) in cases {
            assert_eq!(es_number(*v), *want, "value {:e}", v);
        }
    }
}
