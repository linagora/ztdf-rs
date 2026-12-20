//! The assertions of a manifest that this version reads: the system metadata
//! that the Java SDK adds to every object it writes.
//!
//! No statement is read. What is checked is that the assertion is the one that
//! the Java SDK writes, and that its binding holds, so that an assertion that
//! was changed after it was bound, or that was bound to another object, refuses
//! the object. The binding is the one that docs/interop-notes.md (O17) records:
//! a compact JWS signed with HS256 under the payload key, whose claims are the
//! hash of the assertion (`assertionHash`) and the hashes of the segments
//! followed by it (`assertionSig`).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::Integrity;
use crate::crypto::{equal, hex, hmac_sha256};

/// The fields of an assertion that the Java SDK writes for its system metadata,
/// the binding apart, and those of its statement.
const FIELDS: [&str; 5] = ["id", "type", "scope", "appliesToState", "statement"];
const STATEMENT_FIELDS: [&str; 3] = ["format", "schema", "value"];

/// Whether `assertion` is the system metadata that the Java SDK adds to every
/// object, in the shape that it has there: these fields and no other, apart
/// from the binding, these values for the ones that name it, and strings
/// everywhere. Whether its binding holds is another question, which comes once
/// the key is known.
pub(crate) fn is_system_metadata(assertion: &Value) -> bool {
    let (Some(assertion), Some(statement)) = (
        assertion.as_object(),
        assertion.get("statement").and_then(Value::as_object),
    ) else {
        return false;
    };
    let is = |map: &Map<String, Value>, field: &str, wanted: &str| {
        map.get(field).and_then(Value::as_str) == Some(wanted)
    };
    only_fields(assertion, &FIELDS, Some("binding"))
        && only_fields(statement, &STATEMENT_FIELDS, None)
        && is(assertion, "id", "system-metadata")
        && is(assertion, "type", "other")
        && is(assertion, "scope", "payload")
        && is(assertion, "appliesToState", "unencrypted")
        && is(statement, "format", "json")
        && is(statement, "schema", "system-metadata-v1")
        && statement.get("value").is_some_and(Value::is_string)
}

/// Whether `map` has all of `fields` and no other field than them and `also`.
fn only_fields(map: &Map<String, Value>, fields: &[&str], also: Option<&str>) -> bool {
    fields.iter().all(|field| map.contains_key(*field))
        && map
            .keys()
            .all(|key| fields.contains(&key.as_str()) || Some(key.as_str()) == also)
}

/// Checks the binding of each of `assertions`, which `is_system_metadata`
/// accepted, against the payload key and the hashes of the segments, one after
/// the other, as the manifest gives them.
pub(crate) fn verify_bindings(
    key: &[u8; 32],
    assertions: &[Value],
    aggregate: &[u8],
) -> Result<(), Integrity> {
    for assertion in assertions {
        if binding_holds(key, assertion, aggregate).is_none() {
            let id = assertion
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(Integrity::AssertionBinding { id: id.to_owned() });
        }
    }
    Ok(())
}

/// `Some` if the binding of `assertion` holds, and `None` for anything else:
/// there is a single way for it to hold, and the others do not matter.
fn binding_holds(key: &[u8; 32], assertion: &Value, aggregate: &[u8]) -> Option<()> {
    let binding = assertion.get("binding")?.as_object()?;
    if !binding.get("method")?.as_str()?.eq_ignore_ascii_case("jws") {
        return None;
    }
    let token = binding.get("signature")?.as_str()?;
    let mut parts = token.split('.');
    let (header, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }

    // The signature first: nothing of a token that was not signed under this
    // object's key is read any further. It is checked over the text of the
    // token, as written, and not over what a JSON parser makes of it.
    let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
    let signing_input = format!("{header}.{claims}");
    if !equal(&hmac_sha256(key, signing_input.as_bytes()), &signature) {
        return None;
    }
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if header.get("alg")?.as_str()? != "HS256" || header.get("crit").is_some() {
        return None;
    }

    // What is signed must be about this assertion, and this object.
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
    // The signature has held, so the claims are the key's own. The hash they
    // give is of public text, so it is no secret, but a value that a key
    // vouches for is compared like one: nothing in a verification is left to
    // `==` for a reader to ask whether it matters.
    let hash = Sha256::digest(canonical(assertion)?.as_bytes());
    let claimed = claims.get("assertionHash")?.as_str()?;
    if !equal(claimed.as_bytes(), hex(&hash).as_bytes()) {
        return None;
    }
    let covered = STANDARD
        .decode(claims.get("assertionSig")?.as_str()?)
        .ok()?;
    equal(&covered, &[aggregate, hash.as_slice()].concat()).then_some(())
}

/// The canonical form of `assertion` without its binding, as the bindings of
/// the Java SDK hash it: the fields of each object in the order of their
/// names, no whitespace, strings in the form that JSON gives them. That is the
/// canonical JSON of RFC 8785 for the objects of strings that an assertion of
/// the system metadata is. `None` for any other value.
fn canonical(assertion: &Value) -> Option<String> {
    let mut text = String::new();
    write_object(assertion.as_object()?, Some("binding"), &mut text)?;
    Some(text)
}

fn write_object(map: &Map<String, Value>, left_out: Option<&str>, text: &mut String) -> Option<()> {
    let mut fields: Vec<_> = map
        .iter()
        .filter(|(name, _)| Some(name.as_str()) != left_out)
        .collect();
    // Byte order of UTF-8 is the order of code points, which is JCS's own for
    // the names of these fields: they are ASCII.
    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    text.push('{');
    for (position, (name, value)) in fields.into_iter().enumerate() {
        if position > 0 {
            text.push(',');
        }
        text.push_str(&Value::String(name.clone()).to_string());
        text.push(':');
        match value {
            Value::String(_) => text.push_str(&value.to_string()),
            Value::Object(inner) => write_object(inner, None, text)?,
            _ => return None,
        }
    }
    text.push('}');
    Some(())
}
