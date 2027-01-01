//! `bvc2:` credential bundles: a self-contained, minimal Edge document.
//!
//! An Edge document needs only `endpoint`, `[credential].private` and
//! `[trust]` (plus one `address` line when static). Everything else the runtime
//! verifies — signed objects, certificates, device keys, the route grant — is
//! packed into that single `private` value.
//!
//! The bundle is a transport encoding, not a trust boundary. It expands to the
//! exact tables a full document carries and *replaces nothing*: the expanded
//! document goes through the ordinary schema and every signature check. A
//! bundle contains private keys and is as secret as the keys themselves.
//!
//! ```text
//! "bvc2:" + standard base64 of
//!   "BVC2" | count u16 | count * ( key_len u8 | key | kind u8 | value )
//!   kind 0 text, 2 lowercase hex, 3 canonical base64: len u32 | bytes
//!   kind 1 integer: u64
//! ```
//! All integers are big-endian. Kinds 2 and 3 store the decoded bytes, which
//! keeps post-quantum signatures at their real size.

use toml::{Table, Value};

pub const PREFIX: &str = "bvc2:";
const MAGIC: &[u8; 4] = b"BVC2";
const MAX_ENTRIES: usize = 64;
const MAX_KEY: usize = 64;
/// A dynamic Edge carries about 86 KiB of certificates and signatures.
const MAX_RAW: usize = 96 * 1024;
/// Text form bound: base64 of [`MAX_RAW`] plus the prefix.
pub const MAX_TEXT: usize = MAX_RAW.div_ceil(3) * 4 + PREFIX.len();
/// Sections a bundle may fill, with the keys that must stay on disk instead.
const SECTIONS: [&str; 3] = ["hop", "credential", "business"];
const ROUTE_GRANT_KEYS: [&str; 3] = [
    "route-grant",
    "route-grant-authorization",
    "route-grant-mldsa65",
];

const TEXT: u8 = 0;
const INTEGER: u8 = 1;
const HEX: u8 = 2;
const BASE64: u8 = 3;

/// Fieldless on purpose: an error never echoes bundle bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleError {
    TooLarge,
    Malformed,
    /// The document also spells out something the bundle provides.
    Ambiguous,
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "E_CREDENTIAL_BUNDLE_TOO_LARGE",
            Self::Malformed => "E_CREDENTIAL_BUNDLE_MALFORMED",
            Self::Ambiguous => "E_CREDENTIAL_BUNDLE_AMBIGUOUS: a bvc2 credential replaces [hop], the other [credential] keys and route-grant",
        })
    }
}

fn bundle_text(document: &Table) -> Option<&str> {
    let text = document.get("credential")?.get("private")?.as_str()?;
    (text.starts_with(PREFIX) || text.starts_with("bvc1:")).then_some(text)
}

/// The full document behind a minimal one, or `None` when it has no bundle.
pub fn expand(document: &Table) -> Result<Option<Table>, BundleError> {
    let Some(text) = bundle_text(document) else {
        return Ok(None);
    };
    let entries = decode(text)?;
    let mut full = document.clone();
    let on_disk = |section: &str, key: &str| {
        document.get(section).and_then(|table| table.get(key)).is_some()
    };
    let credential = document.get("credential").and_then(Value::as_table);
    if document.contains_key("hop")
        || credential.is_none_or(|table| table.len() != 1)
        || ROUTE_GRANT_KEYS.iter().any(|key| on_disk("business", key))
    {
        return Err(BundleError::Ambiguous);
    }
    full.remove("credential");
    for (name, value) in entries {
        let (section, key) = name.split_once('.').ok_or(BundleError::Malformed)?;
        if !SECTIONS.contains(&section)
            || (section == "business" && !ROUTE_GRANT_KEYS.contains(&key))
        {
            return Err(BundleError::Malformed);
        }
        full.entry(section)
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .ok_or(BundleError::Malformed)?
            .insert(key.to_owned(), value);
    }
    // A bundle never nests, so expansion happens exactly once.
    if bundle_text(&full).is_some() {
        return Err(BundleError::Malformed);
    }
    Ok(Some(full))
}

/// Rewrite a full Edge document as its minimal equivalent. Operator settings
/// such as ports or routing stay visible; only material moves into the bundle.
pub fn minimize(document: &Table) -> Result<String, BundleError> {
    if bundle_text(document).is_some() {
        return Err(BundleError::Ambiguous);
    }
    let mut entries = Vec::new();
    let mut visible = document.clone();
    for section in SECTIONS {
        let Some(table) = visible.get_mut(section).and_then(Value::as_table_mut) else {
            continue;
        };
        let keys: Vec<String> = table
            .keys()
            .filter(|key| section != "business" || ROUTE_GRANT_KEYS.contains(&key.as_str()))
            .cloned()
            .collect();
        for key in keys {
            let value = table.remove(&key).ok_or(BundleError::Malformed)?;
            entries.push((format!("{section}.{key}"), value));
        }
        // What is left at its default says nothing; keep the file minimal.
        if section == "business" {
            table.retain(|key, value| match value {
                Value::Boolean(true) => key != "enabled",
                Value::Array(ports) => !ports.is_empty(),
                _ => true,
            });
        }
        if table.is_empty() {
            visible.remove(section);
        }
    }
    let mut credential = Table::new();
    credential.insert("private".to_owned(), encode(&entries)?.into());
    visible.insert("credential".to_owned(), Value::Table(credential));
    // `endpoint`, `address` and other scalars must precede every table.
    let (scalars, tables): (Table, Table) =
        visible.into_iter().partition(|(_, value)| !value.is_table());
    Ok(format!("{scalars}\n{tables}"))
}

fn encode(entries: &[(String, Value)]) -> Result<String, BundleError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(BundleError::TooLarge);
    }
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (key, value) in entries {
        if !valid_key(key) {
            return Err(BundleError::Malformed);
        }
        raw.push(key.len() as u8);
        raw.extend_from_slice(key.as_bytes());
        match value {
            Value::Integer(number) => {
                raw.push(INTEGER);
                raw.extend_from_slice(&u64::try_from(*number).map_err(|_| BundleError::Malformed)?.to_be_bytes());
            }
            Value::String(text) => {
                let (kind, bytes) = pack(text);
                raw.push(kind);
                raw.extend_from_slice(&u32::try_from(bytes.len()).map_err(|_| BundleError::TooLarge)?.to_be_bytes());
                raw.extend_from_slice(&bytes);
            }
            _ => return Err(BundleError::Malformed),
        }
        if raw.len() > MAX_RAW {
            return Err(BundleError::TooLarge);
        }
    }
    Ok(format!("{PREFIX}{}", openssl::base64::encode_block(&raw)))
}

/// The most compact lossless form of one string.
fn pack(text: &str) -> (u8, Vec<u8>) {
    if !text.is_empty() {
        if let Some(bytes) = unhex(text) {
            return (HEX, bytes);
        }
        if let Some(bytes) = unbase64(text) {
            return (BASE64, bytes);
        }
    }
    (TEXT, text.as_bytes().to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

/// Canonical standard base64 only, so that decoding is exactly reversible.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) || !text.is_ascii() {
        return None;
    }
    let bytes = openssl::base64::decode_block(text).ok()?;
    (openssl::base64::encode_block(&bytes) == text).then_some(bytes)
}

fn valid_key(key: &str) -> bool {
    (1..=MAX_KEY).contains(&key.len())
        && key.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
}

fn decode(text: &str) -> Result<Vec<(String, Value)>, BundleError> {
    if text.len() > MAX_TEXT {
        return Err(BundleError::TooLarge);
    }
    let raw = text
        .strip_prefix(PREFIX)
        .and_then(unbase64)
        .ok_or(BundleError::Malformed)?;
    parse(&raw).ok_or(BundleError::Malformed)
}

fn parse(mut raw: &[u8]) -> Option<Vec<(String, Value)>> {
    fn take<'a>(raw: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = raw.split_at_checked(n)?;
        *raw = tail;
        Some(head)
    }
    if take(&mut raw, 4)? != MAGIC {
        return None;
    }
    let count = usize::from(u16::from_be_bytes(take(&mut raw, 2)?.try_into().ok()?));
    if !(1..=MAX_ENTRIES).contains(&count) {
        return None;
    }
    let mut entries: Vec<(String, Value)> = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(take(&mut raw, 1)?[0]);
        let key = std::str::from_utf8(take(&mut raw, length)?).ok()?.to_owned();
        if !valid_key(&key) || entries.iter().any(|(seen, _)| *seen == key) {
            return None;
        }
        let kind = take(&mut raw, 1)?[0];
        let value = if kind == INTEGER {
            let number = u64::from_be_bytes(take(&mut raw, 8)?.try_into().ok()?);
            Value::Integer(i64::try_from(number).ok()?)
        } else {
            let length = u32::from_be_bytes(take(&mut raw, 4)?.try_into().ok()?);
            let bytes = take(&mut raw, usize::try_from(length).ok()?)?;
            let text = match kind {
                TEXT => std::str::from_utf8(bytes).ok()?.to_owned(),
                HEX => hex(bytes),
                BASE64 => openssl::base64::encode_block(bytes),
                _ => return None,
            };
            // One value has one encoding; anything else is not our encoder's.
            if pack(&text).0 != kind {
                return None;
            }
            Value::String(text)
        };
        entries.push((key, value));
    }
    raw.is_empty().then_some(entries)
}

#[cfg(test)]
mod tests;
