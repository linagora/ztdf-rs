//! `ztdf inspect`: what an object says, and what can be checked of it without
//! the key.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use ztdf::Tdf;

/// What an object says. Nothing secret is in it: the wrapped keys are left
/// out, and so is everything that only the key opens.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    schema_version: Option<String>,
    payload: PayloadSummary,
    cipher: String,
    key_access: Vec<KeyAccessSummary>,
    policy: Option<PolicySummary>,
    assertions: Vec<String>,
    checks_without_key: Checks,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PayloadSummary {
    url: String,
    protocol: String,
    mime_type: Option<String>,
    segments: usize,
    segment_size_default: u64,
    /// The sum of the segments' sizes, or nothing when it is more than a number
    /// holds.
    plaintext_bytes: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyAccessSummary {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    kid: Option<String>,
    sid: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicySummary {
    uuid: String,
    attributes: Vec<String>,
    dissem: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Checks {
    passed: bool,
    failure: Option<String>,
}

/// The policy as the manifest holds it: the base64 of its JSON.
fn policy(text: &str) -> Option<PolicySummary> {
    #[derive(Deserialize)]
    struct Policy {
        uuid: String,
        body: Body,
    }
    #[derive(Deserialize)]
    struct Body {
        #[serde(rename = "dataAttributes")]
        data_attributes: Option<Vec<Attribute>>,
        dissem: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct Attribute {
        attribute: String,
    }
    let json = STANDARD.decode(text).ok()?;
    let policy: Policy = serde_json::from_slice(&json).ok()?;
    Some(PolicySummary {
        uuid: policy.uuid,
        attributes: policy
            .body
            .data_attributes
            .unwrap_or_default()
            .into_iter()
            .map(|attribute| attribute.attribute)
            .collect(),
        dissem: policy.body.dissem.unwrap_or_default(),
    })
}

impl Summary {
    pub fn of(tdf: &Tdf) -> Self {
        let manifest = tdf.manifest();
        let info = &manifest.encryption_information;
        let integrity = &info.integrity_information;
        // What the manifest says, which nobody vouches for: the sizes of an
        // object that was made to be wrong can add up to more than a number holds.
        let plaintext_bytes = integrity
            .segments
            .iter()
            .map(|segment| {
                segment
                    .segment_size
                    .unwrap_or(integrity.segment_size_default)
            })
            .try_fold(0_u64, u64::checked_add);
        let checks_without_key = match tdf.check_without_key() {
            Ok(()) => Checks {
                passed: true,
                failure: None,
            },
            Err(error) => Checks {
                passed: false,
                failure: Some(error.to_string()),
            },
        };
        Self {
            schema_version: manifest.schema_version.clone(),
            payload: PayloadSummary {
                url: manifest.payload.url.clone(),
                protocol: manifest.payload.protocol.clone(),
                mime_type: manifest.payload.mime_type.clone(),
                segments: integrity.segments.len(),
                segment_size_default: integrity.segment_size_default,
                plaintext_bytes,
            },
            cipher: info.method.algorithm.clone(),
            key_access: info
                .key_access
                .iter()
                .map(|key_access| KeyAccessSummary {
                    kind: key_access.kind.as_str().to_owned(),
                    url: key_access.url.clone(),
                    kid: key_access.kid.clone(),
                    sid: key_access.sid.clone(),
                })
                .collect(),
            policy: policy(&info.policy),
            assertions: manifest
                .assertions
                .iter()
                .map(|assertion| {
                    assertion
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("(no id)")
                        .to_owned()
                })
                .collect(),
            checks_without_key,
        }
    }

    /// The failure of the checks that need no key, if there is one.
    pub fn failure(&self) -> Option<&str> {
        self.checks_without_key.failure.as_deref()
    }

    pub fn json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a summary is JSON")
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        let line = |out: &mut String, text: String| {
            out.push_str(&text);
            out.push('\n');
        };
        line(
            &mut out,
            match &self.schema_version {
                Some(version) => format!("schema version: {version}"),
                None => "schema version: none (older than 4.3.0)".into(),
            },
        );
        let payload = &self.payload;
        let plaintext = match payload.plaintext_bytes {
            Some(bytes) => format!("{bytes} bytes of plaintext"),
            None => "more bytes of plaintext than any number holds".into(),
        };
        line(
            &mut out,
            format!(
                "payload: {} ({}), {} segments of {} bytes at most, {}, media type {}",
                payload.url,
                payload.protocol,
                payload.segments,
                payload.segment_size_default,
                plaintext,
                payload.mime_type.as_deref().unwrap_or("not given"),
            ),
        );
        line(&mut out, format!("cipher: {}", self.cipher));
        line(
            &mut out,
            format!("key access objects: {}", self.key_access.len()),
        );
        for (number, key_access) in self.key_access.iter().enumerate() {
            let mut text = format!("  {}. {}", number + 1, key_access.kind);
            if let Some(kid) = &key_access.kid {
                let _ = write!(text, ", kid {kid}");
            }
            if let Some(sid) = key_access.sid.as_deref().filter(|sid| !sid.is_empty()) {
                let _ = write!(text, ", sid {sid}");
            }
            let _ = write!(text, ", url {}", key_access.url);
            line(&mut out, text);
        }
        match &self.policy {
            Some(policy) => {
                line(&mut out, format!("policy: {}", policy.uuid));
                if policy.attributes.is_empty() {
                    line(&mut out, "  attributes: none".into());
                } else {
                    for attribute in &policy.attributes {
                        line(&mut out, format!("  attribute: {attribute}"));
                    }
                }
                if !policy.dissem.is_empty() {
                    line(&mut out, format!("  dissem: {}", policy.dissem.join(", ")));
                }
            }
            None => line(&mut out, "policy: not readable".into()),
        }
        if self.assertions.is_empty() {
            line(&mut out, "assertions: none".into());
        } else {
            line(
                &mut out,
                format!("assertions: {}", self.assertions.join(", ")),
            );
        }
        line(
            &mut out,
            match &self.checks_without_key.failure {
                None => "checks that need no key: passed (the segments' sizes add up to the \
                         payload, and each segment's hash is the tag that ends it)"
                    .into(),
                Some(failure) => format!("checks that need no key: failed ({failure})"),
            },
        );
        line(
            &mut out,
            "checks that need the key, from the KAS: the policy binding, the root signature, \
             the segments"
                .into(),
        );
        out
    }
}
