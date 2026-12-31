use toml::{Table, Value};

use super::{Sink, write_hop_key, write_protected, write_scalar, write_section};
use crate::config::v4::model::Config;

/// Top-level keys of `[core.control]` in canonical order: the schema's closed
/// key set (`schema::CORE_CONTROL_KEYS`). The parent table is rendered by
/// [`emit_control`]; every nested table is sorted by key, because its key
/// space is decoder-owned and user-controlled, so insertion order must never
/// reach the digest or the redacted document.
const CONTROL_KEY_ORDER: &[&str] = &[
    "manifest",
    "manifest-ed25519",
    "manifest-mldsa65",
    "grants",
    "revokers",
    "key-bindings",
    "status",
    "peer-hops",
    "peers",
    "fence",
    // Relay grants render last, after `fence`, as `[[core.control.relay-grants]]`.
    "relay-grants",
];

/// Emit the public `[core.control]` evidence block of a Core document.
///
/// The block is opaque to this layer: every value under it is a potentially
/// sensitive string (operator-supplied, never shape-checked here), so the
/// emitter routes every string leaf through [`Sink::protected`]. The redacted
/// sink therefore writes `""` for all of them, recursively through arrays and
/// inline tables, while the digest and test sinks keep the exact canonical
/// escaped bytes. Integers and booleans are public shape and are written as
/// such.
///
/// Section paths are built from the canonical key order, never from a stored
/// table's insertion order, and `core.control` is written exactly once as the
/// parent header, so no nested section can duplicate it.
pub(super) fn emit_control(config: &Config, sink: &mut impl Sink) {
    let Some(control) = config.control.as_ref() else {
        return;
    };
    write_section(sink, &["core", "control"], false);
    let mut path = vec!["core", "control"];
    emit_table(control.table(), sink, CONTROL_KEY_ORDER, &mut path);
}

/// Emit one table's entries in canonical order: `key_order` first, then every
/// remaining key in ascending byte order.
fn emit_table<'a>(
    table: &'a Table,
    sink: &mut impl Sink,
    key_order: &[&'a str],
    path: &mut Vec<&'a str>,
) {
    let keys = canonical_keys(table, key_order);
    for key in keys {
        let Some(value) = table.get(key) else {
            continue;
        };
        emit_table_entry(key, value, sink, path);
    }
}

fn emit_table_entry<'a>(
    key: &'a str,
    value: &'a Value,
    sink: &mut impl Sink,
    path: &mut Vec<&'a str>,
) {
    match value {
        Value::Table(table) => {
            path.push(key);
            write_section(sink, path, false);
            emit_table(table, sink, &[], path);
            path.pop();
        }
        Value::Array(values) if values.is_empty() => {
            write_hop_key(sink, key);
            sink.text(" = []\n");
        }
        Value::Array(values)
            if !values.is_empty()
                && values.iter().all(|value| matches!(value, Value::Table(_))) =>
        {
            for table in values {
                if let Value::Table(table) = table {
                    path.push(key);
                    write_section(sink, path, true);
                    emit_table(table, sink, &[], path);
                    path.pop();
                }
            }
        }
        _ => write_entry(key, value, sink),
    }
}

/// `key_order` members that are present, then every other key sorted.
pub(super) fn canonical_keys<'a>(table: &'a Table, key_order: &[&'a str]) -> Vec<&'a str> {
    let mut keys: Vec<&str> = key_order
        .iter()
        .copied()
        .filter(|key| table.contains_key(*key))
        .collect();
    let mut extra: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|key| !key_order.contains(key))
        .collect();
    extra.sort_unstable();
    keys.extend(extra);
    keys
}

/// Emit one scalar, array or (non-section) value under `key`.
fn write_entry(key: &str, value: &Value, sink: &mut impl Sink) {
    match value {
        Value::String(value) => write_protected(sink, key, value),
        Value::Integer(value) => write_scalar(sink, key, value),
        Value::Boolean(value) => write_scalar(sink, key, value),
        Value::Float(value) => write_scalar(sink, key, format_float(*value)),
        Value::Datetime(value) => write_scalar(sink, key, value),
        Value::Array(values) => {
            write_hop_key(sink, key);
            sink.text(" = [");
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    sink.text(", ");
                }
                emit_inline_value(value, sink);
            }
            sink.text("]\n");
        }
        Value::Table(_) => {}
    }
}

/// Emit one array element or inline-table value, recursively.
fn emit_inline_value(value: &Value, sink: &mut impl Sink) {
    match value {
        Value::String(value) => sink.protected(value),
        Value::Integer(value) => sink.text(&value.to_string()),
        Value::Boolean(value) => sink.text(if *value { "true" } else { "false" }),
        Value::Float(value) => sink.text(&format_float(*value)),
        Value::Datetime(value) => sink.text(&value.to_string()),
        Value::Array(values) => {
            sink.text("[");
            for (index, item) in values.iter().enumerate() {
                if index != 0 {
                    sink.text(", ");
                }
                emit_inline_value(item, sink);
            }
            sink.text("]");
        }
        Value::Table(table) => {
            sink.text("{ ");
            for (index, key) in canonical_keys(table, &[]).into_iter().enumerate() {
                if index != 0 {
                    sink.text(", ");
                }
                write_hop_key(sink, key);
                sink.text(" = ");
                emit_inline_value(&table[key], sink);
            }
            sink.text(" }");
        }
    }
}

/// Deterministic TOML spelling of one float. The schema refuses non-finite
/// numbers before `Config`, so only finite values reach this; `Display` for
/// `f64` is the shortest round-trip form, which is stable for one value. A
/// whole number keeps a `.0` suffix so it stays a TOML float on re-parse.
fn format_float(value: f64) -> String {
    if value == value.trunc() && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}
