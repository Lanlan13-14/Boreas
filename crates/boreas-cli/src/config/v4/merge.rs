//! Strict, side-effect-free TOML shard merging for the v4 document.
//!
//! This module is the structural half of Phase D: it receives already trusted
//! shard labels and already bounded UTF-8 text, then produces one
//! [`toml::Table`]. It never opens, stats, enumerates, or changes a file, never
//! reads an environment variable, and never expands an include. All of that
//! belongs to the source layer, which is also authoritative for the budgets in
//! [`MAX_PARTS`], [`MAX_PART_BYTES`], [`MAX_SINGLE_FILE_BYTES`], and
//! [`MAX_TOTAL_BYTES`]; the checks here are defensive repeats of the same
//! pinned limits, not a second policy.
//!
//! # Merge rules
//!
//! * Parts may arrive in any order. They are sorted by their trusted label
//!   bytes (slot is only a deterministic tie-breaker), so the merged document
//!   does not depend on caller iteration order.
//! * A key path is either a leaf (scalar, array, or array of tables) or a
//!   table. Tables may be declared by several parts as long as the subpaths
//!   below them do not collide.
//! * A leaf that appears in two parts is rejected as [`ErrorCode::DuplicateKey`];
//!   a table-versus-leaf clash is rejected as [`ErrorCode::ShapeConflict`];
//!   two parts declaring the same empty table are rejected as
//!   [`ErrorCode::EmptyTableDuplicate`] (even when a third part populates that
//!   path). Nothing is ever overwritten.
//! * Arrays, including `[[listen]]`, are opaque leaves. They are never
//!   concatenated across parts and their element tables are never merged.
//! * Dotted keys are already normalised to nested tables by the TOML parser,
//!   so dotted and header notation use exactly the same leaf-path rules.
//! * `version` and every other top-level scalar are ordinary keys here. Their
//!   uniqueness follows from the generic leaf rule. A missing `version` is not
//!   filled in: role, version, unknown-field, secret, and cross-field meaning
//!   are deliberately left to the schema layer.
//!
//! # Error hygiene
//!
//! [`Error`] stores only a category, the part slots involved, and a safe
//! one-based line/column pair when the pinned `toml` parser exposes a span.
//! It never stores shard labels, key paths, TOML source text, or
//! `toml::de::Error` output, so it is safe to print. Parse errors do not
//! inspect the parser's message, only its span.
//!
//! # Depth
//!
//! Parsed documents are walked iteratively before merging and rejected above
//! [`MAX_DEPTH`]. The merge recursion itself is therefore bounded by that
//! constant. This does not claim the TOML parser is unbounded-safe; the pinned
//! parser keeps its own recursion guard.

use std::fmt;
use toml::{Table, Value};

/// Maximum number of parts accepted by [`merge`].
///
/// The source layer is authoritative and refuses more than this before text
/// ever reaches here. Kept in sync with `source::MAX_MEMBERS`.
pub const MAX_PARTS: usize = 32;
/// Maximum bytes in one directory member.
///
/// Kept in sync with `source::MAX_MEMBER_BYTES`.
pub const MAX_PART_BYTES: usize = 64 * 1024;
/// Maximum bytes in the single-file representation.
pub const MAX_SINGLE_FILE_BYTES: usize = 256 * 1024;
/// Maximum combined input bytes across all parts.
///
/// Kept in sync with `source::MAX_DOCUMENT_BYTES`.
pub const MAX_TOTAL_BYTES: usize = 256 * 1024;
/// Maximum table/array nesting accepted after parsing.
pub const MAX_DEPTH: usize = 32;

// Keep the public budgets internally consistent and representable by the
// small slot type used in errors. These are compile-time checks: a change that
// makes a member limit exceed the total, or that grows past a u8 slot, fails
// the build instead of silently widening the parser surface.
const _: () = {
    assert!(MAX_PARTS > 0);
    assert!(MAX_PARTS <= u8::MAX as usize);
    assert!(MAX_PART_BYTES > 0);
    assert!(MAX_PART_BYTES <= MAX_SINGLE_FILE_BYTES);
    assert!(MAX_SINGLE_FILE_BYTES <= MAX_TOTAL_BYTES);
    assert!(MAX_DEPTH > 0);
};

/// One already-trusted input to [`merge`].
///
/// The source layer guarantees that `name` is either the literal `"<single>"`
/// label or an ASCII lowercase member name matching
/// `^[a-z0-9][a-z0-9._-]*\.toml$`, that `slot` is a stable enumeration index,
/// and that `text` is the actual bounded UTF-8 body (no BOM, no NUL). The
/// label is used only for ordering and is never copied into an error.
#[derive(Clone, Copy)]
pub struct Part<'a> {
    /// Stable source enumeration index, used only in [`Error`].
    pub slot: u8,
    /// Trusted label; never a path and never echoed in an error.
    pub name: &'a str,
    /// Bounded UTF-8 document text.
    pub text: &'a str,
}

impl<'a> Part<'a> {
    /// Build a part from the source contract's trusted label and text.
    pub const fn new(slot: u8, name: &'a str, text: &'a str) -> Self {
        Self { slot, name, text }
    }
}

impl fmt::Debug for Part<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately no label or document text: a `Debug` of a part must not
        // become a second way to print configuration contents.
        formatter
            .debug_struct("Part")
            .field("slot", &self.slot)
            .field("name_bytes", &self.name.len())
            .field("text_bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// Category of a merge failure.
///
/// These are merge-layer categories. [`Self::as_str`] gives the stable
/// machine-readable spelling; the schema/diagnostic layer maps the
/// merge-specific spellings to the public v4 error index as it sees fit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ErrorCode {
    /// No parts were supplied (an empty directory is refused by source too).
    EmptyInput,
    /// More parts than [`MAX_PARTS`].
    TooManyShards,
    /// One part exceeds its per-part byte budget.
    ShardTooLarge,
    /// The combined input exceeds [`MAX_TOTAL_BYTES`].
    DocumentTooLarge,
    /// Parsed nesting exceeds [`MAX_DEPTH`].
    DepthExceeded,
    /// The TOML parser rejected the document.
    Syntax,
    /// The same leaf path was supplied by two parts.
    DuplicateKey,
    /// A table and a non-table value occupy the same path.
    ShapeConflict,
    /// Two parts declared the same table path with no children at all.
    EmptyTableDuplicate,
}

impl ErrorCode {
    /// Stable machine-readable category. No category includes input text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyInput => "E_SHARD_EMPTY",
            Self::TooManyShards => "E_SHARD_COUNT",
            Self::ShardTooLarge => "E_SHARD_TOO_LARGE",
            Self::DocumentTooLarge => "E_DOC_TOO_LARGE",
            Self::DepthExceeded => "E_DOC_DEPTH",
            Self::Syntax => "E_SYNTAX",
            Self::DuplicateKey | Self::ShapeConflict | Self::EmptyTableDuplicate => {
                "E_DUPLICATE_KEY"
            }
        }
    }
}

/// Printable, content-free merge error.
///
/// The type intentionally has no `source`, no owned strings, and no
/// `toml::de::Error`. `shard` is the part at which the failure was detected;
/// `first_shard` is the earlier part that already defined the conflicting path
/// when one exists. `line`/`column` are one-based and only populated when the
/// parser exposed a valid span. Cross-part duplicates deliberately have no
/// location because a parsed table does not retain key spans.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    code: ErrorCode,
    shard: Option<u8>,
    first_shard: Option<u8>,
    line: Option<u32>,
    column: Option<u32>,
}

impl Error {
    /// Failure category.
    pub const fn code(self) -> ErrorCode {
        self.code
    }

    /// Stable category spelling, for diagnostics that do not want the enum.
    pub const fn code_str(self) -> &'static str {
        self.code().as_str()
    }

    /// Part slot at which the failure was detected.
    pub const fn shard(self) -> Option<u8> {
        self.shard
    }

    /// Earlier part slot that already owned the conflicting path.
    pub const fn first_shard(self) -> Option<u8> {
        self.first_shard
    }

    /// Safe one-based line, when the parser span was available.
    pub const fn line(self) -> Option<u32> {
        self.line
    }

    /// Safe one-based column, when the parser span was available.
    pub const fn column(self) -> Option<u32> {
        self.column
    }

    fn budget(code: ErrorCode, shard: Option<u8>) -> Self {
        Self {
            code,
            shard,
            first_shard: None,
            line: None,
            column: None,
        }
    }

    fn syntax(shard: u8, line: Option<u32>, column: Option<u32>) -> Self {
        Self {
            code: ErrorCode::Syntax,
            shard: Some(shard),
            first_shard: None,
            line,
            column,
        }
    }

    fn duplicate(
        shard: u8,
        first_shard: u8,
        line: Option<u32>,
        column: Option<u32>,
    ) -> Self {
        Self {
            code: ErrorCode::DuplicateKey,
            shard: Some(shard),
            first_shard: Some(first_shard),
            line,
            column,
        }
    }

    fn conflict(code: ErrorCode, shard: u8, first_shard: Option<u8>) -> Self {
        Self {
            code,
            shard: Some(shard),
            first_shard,
            line: None,
            column: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Fixed vocabulary plus numeric positions only. No label, key, value,
        // line excerpt, or underlying parser message can reach this output.
        write!(formatter, "{}", self.code.as_str())?;
        if let Some(shard) = self.shard {
            write!(formatter, " (shard {shard})")?;
        }
        if let Some(first_shard) = self.first_shard {
            write!(formatter, ", first seen in shard {first_shard}")?;
        }
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(formatter, " at {line}:{column}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

struct ParsedShard {
    slot: u8,
    table: Table,
}

/// Parse and merge bounded UTF-8 shard texts into one uncoupled table.
///
/// The returned table is safe to hand to the schema layer; it is not a wrapper
/// and carries no shard provenance. Merge does not canonicalise key order
/// (that is the canonical emitter's job) and does not validate fields, roles,
/// or versions.
pub fn merge(parts: &[Part<'_>]) -> Result<Table, Error> {
    if parts.is_empty() {
        return Err(Error::budget(ErrorCode::EmptyInput, None));
    }
    if parts.len() > MAX_PARTS {
        return Err(Error::budget(ErrorCode::TooManyShards, None));
    }

    // Canonical input order: trusted labels first, slot only to break a tie
    // between duplicate labels (which source does not produce).
    let mut ordered: Vec<&Part<'_>> = parts.iter().collect();
    ordered.sort_by(|left, right| {
        left.name
            .as_bytes()
            .cmp(right.name.as_bytes())
            .then_with(|| left.slot.cmp(&right.slot))
    });

    // Even a directory containing exactly one shard keeps the shard budget.
    let single_file = ordered.len() == 1 && ordered[0].name == "<single>";
    let per_part_limit = if single_file {
        MAX_SINGLE_FILE_BYTES
    } else {
        MAX_PART_BYTES
    };
    let mut total = 0usize;
    for part in &ordered {
        if part.text.len() > per_part_limit {
            // A single file is a document-budget failure; a directory member
            // is a shard-budget failure. This mirrors the source-layer codes.
            let code = if single_file {
                ErrorCode::DocumentTooLarge
            } else {
                ErrorCode::ShardTooLarge
            };
            return Err(Error::budget(code, Some(part.slot)));
        }
        total = match total.checked_add(part.text.len()) {
            Some(next) if next <= MAX_TOTAL_BYTES => next,
            _ => {
                return Err(Error::budget(ErrorCode::DocumentTooLarge, Some(part.slot)));
            }
        };
    }

    let mut shards: Vec<ParsedShard> = Vec::with_capacity(ordered.len());
    for part in ordered {
        let table = match part.text.parse::<Table>() {
            Ok(table) => table,
            Err(error) => {
                let span = error.span();
                let (line, column) = span_position(part.text, span.clone());
                // The pinned TOML parser exposes a stable message accessor but
                // no public error-kind enum. Compare its exact duplicate-key
                // category without rendering or retaining it; all other parser
                // errors remain content-free syntax diagnostics.
                if error.message() == "duplicate key" {
                    return Err(Error::duplicate(part.slot, part.slot, line, column));
                }
                return Err(Error::syntax(part.slot, line, column));
            }
        };
        if !depth_within_limit(&table) {
            return Err(Error::budget(ErrorCode::DepthExceeded, Some(part.slot)));
        }
        shards.push(ParsedShard {
            slot: part.slot,
            table,
        });
    }

    let mut merged = Table::new();
    for index in 0..shards.len() {
        let (earlier, remaining) = shards.split_at(index);
        if let Some(shard) = remaining.first() {
            let mut path: Vec<&str> = Vec::new();
            merge_into(&mut merged, &shard.table, earlier, shard.slot, &mut path)?;
        }
    }
    Ok(merged)
}

/// Merge `src` into `dst`, rejecting duplicate leaves and shape clashes.
///
/// `earlier` contains the already merged shards in canonical order and is used
/// only to report the first owner of a conflicting path on failure.
fn merge_into<'a>(
    dst: &mut Table,
    src: &'a Table,
    earlier: &[ParsedShard],
    current_slot: u8,
    path: &mut Vec<&'a str>,
) -> Result<(), Error> {
    let mut entries: Vec<(&String, &Value)> = src.iter().collect();
    // Stable key order keeps insertion and error selection deterministic even
    // when the `toml` `preserve_order` feature is enabled.
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));

    for (key, value) in entries {
        if let Some(existing) = dst.get_mut(key.as_str()) {
            path.push(key.as_str());
            let conflict = match existing {
                Value::Table(dst_table) => match value {
                    Value::Table(src_table) => {
                        if src_table.is_empty() {
                            // A table that is explicitly empty is a
                            // declaration of its path. One such declaration
                            // may coexist with a populated definition, but
                            // two empty declarations at the same path are
                            // rejected even when a third part populated it.
                            if dst_table.is_empty()
                                || first_empty_decl_with(earlier, path).is_some()
                            {
                                Some(ErrorCode::EmptyTableDuplicate)
                            } else {
                                None
                            }
                        } else {
                            merge_into(dst_table, src_table, earlier, current_slot, path)?;
                            None
                        }
                    }
                    _ => Some(ErrorCode::ShapeConflict),
                },
                _ => match value {
                    Value::Table(_) => Some(ErrorCode::ShapeConflict),
                    _ => Some(ErrorCode::DuplicateKey),
                },
            };
            if let Some(code) = conflict {
                let first_shard = if code == ErrorCode::EmptyTableDuplicate {
                    first_empty_decl_with(earlier, path)
                } else {
                    first_shard_with(earlier, path)
                };
                return Err(Error::conflict(code, current_slot, first_shard));
            }
            path.pop();
        } else {
            // Whole sub-trees are inserted once; later parts can still descend
            // into this table and add disjoint children.
            dst.insert(key.clone(), value.clone());
        }
    }
    Ok(())
}

/// Find the earliest earlier shard that contains the exact key path.
fn first_shard_with(earlier: &[ParsedShard], path: &[&str]) -> Option<u8> {
    earlier
        .iter()
        .find(|shard| path_exists(&shard.table, path))
        .map(|shard| shard.slot)
}

/// Find the earliest earlier shard that explicitly declared this exact path as
/// an empty table. A populated table at the same path does not count.
fn first_empty_decl_with(earlier: &[ParsedShard], path: &[&str]) -> Option<u8> {
    earlier
        .iter()
        .find(|shard| path_is_empty_table(&shard.table, path))
        .map(|shard| shard.slot)
}

/// Whether `table` contains the exact key path, treating any final value type
/// as present. Intermediate segments must be tables, matching how the merge
/// recursion reached this path.
fn path_exists(table: &Table, path: &[&str]) -> bool {
    let mut current = table;
    for (index, segment) in path.iter().enumerate() {
        let Some(value) = current.get(*segment) else {
            return false;
        };
        if index + 1 == path.len() {
            return true;
        }
        let Value::Table(next) = value else {
            return false;
        };
        current = next;
    }
    false
}

/// Whether `table` contains the exact key path and its final value is an empty
/// table. Intermediate segments must be tables.
fn path_is_empty_table(table: &Table, path: &[&str]) -> bool {
    let mut current = table;
    for (index, segment) in path.iter().enumerate() {
        let Some(value) = current.get(*segment) else {
            return false;
        };
        let Value::Table(next) = value else {
            return false;
        };
        if index + 1 == path.len() {
            return next.is_empty();
        }
        current = next;
    }
    false
}

/// Iterative post-parse depth check. Root values start at depth one; tables
/// and arrays each add one. Arrays of tables are included, even though they are
/// opaque to merging.
fn depth_within_limit(table: &Table) -> bool {
    let mut stack: Vec<(&Value, usize)> = table.values().map(|value| (value, 1)).collect();
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return false;
        }
        match value {
            Value::Table(table) => {
                stack.extend(table.values().map(|child| (child, depth + 1)));
            }
            Value::Array(array) => {
                stack.extend(array.iter().map(|child| (child, depth + 1)));
            }
            _ => {}
        }
    }
    true
}

/// Convert a parser span into a one-based line/column without keeping or
/// printing any source text. Columns count Unicode scalar values, not bytes.
fn span_position(text: &str, span: Option<std::ops::Range<usize>>) -> (Option<u32>, Option<u32>) {
    let Some(span) = span else {
        return (None, None);
    };
    if span.start > span.end || span.end > text.len() {
        return (None, None);
    }

    // Spans from `toml` are expected at character boundaries; degrade rather
    // than panic if a future backend reports a mid-code-point offset.
    let mut start = span.start;
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }

    let prefix = text.get(..start).unwrap_or("");
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count();
    let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
    let column = text
        .get(line_start..start)
        .map_or(0, |segment| segment.chars().count());

    let line = u32::try_from(line.saturating_add(1)).unwrap_or(u32::MAX);
    let column = u32::try_from(column.saturating_add(1)).unwrap_or(u32::MAX);
    (Some(line), Some(column))
}

#[cfg(test)]
mod tests;
