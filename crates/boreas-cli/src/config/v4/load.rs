//! Shared read-only assembly path for the v4 config tools. Structure validation
//! neither verifies credentials nor starts a node.

use std::{fmt, path::Path};

use super::{merge, model, schema, source};

#[derive(Debug)]
pub(super) enum LoadError {
    Source(source::SourceError),
    Merge(merge::Error),
    Schema(schema::ConfigError),
    EdgeDirectory,
    #[cfg(feature = "openssl-inner-tls")]
    Credential(super::credential_bundle::BundleError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => fmt::Display::fmt(error, f),
            Self::Merge(error) => fmt::Display::fmt(error, f),
            Self::Schema(error) => fmt::Display::fmt(error, f),
            #[cfg(feature = "openssl-inner-tls")]
            Self::Credential(error) => fmt::Display::fmt(error, f),
            Self::EdgeDirectory => {
                f.write_str("E_DIR_EDGE_SINGLE_FILE: Edge requires a single file")
            }
        }
    }
}

pub(super) struct Loaded {
    /// The document exactly as written: what `show` and `digest` describe.
    pub(super) config: model::Config,
    #[cfg_attr(
        not(all(target_os = "linux", feature = "openssl-inner-tls")),
        allow(dead_code, reason = "only the Linux OpenSSL runtime consumes it")
    )]
    pub(super) runtime: Option<model::Config>,
    pub(super) shape: source::Shape,
    pub(super) shards: usize,
    pub(super) ignored_entries: usize,
}

impl Loaded {
    /// The configuration to run or verify, with a bundled credential expanded.
    #[cfg_attr(
        not(all(target_os = "linux", feature = "openssl-inner-tls")),
        allow(dead_code, reason = "only the Linux OpenSSL runtime consumes it")
    )]
    pub(super) fn into_runtime(self) -> model::Config {
        self.runtime.unwrap_or(self.config)
    }
}

pub(super) fn load(path: &Path) -> Result<Loaded, LoadError> {
    let loaded = source::read(path).map_err(LoadError::Source)?;
    // `source` admits at most 32 members and exposes only validated labels.
    // Merge still checks its own allocation bounds before any TOML parsing.
    let parts = loaded
        .members()
        .iter()
        .zip(0u8..)
        .map(|(member, slot)| merge::Part::new(slot, member.name().label(), member.text()))
        .collect::<Vec<_>>();
    let (config, runtime) = validate_expanded(loaded.shape(), &parts)?;
    Ok(Loaded {
        config,
        runtime,
        shape: loaded.shape(),
        shards: parts.len(),
        ignored_entries: loaded.ignored_entries(),
    })
}

/// The runtime configuration of one complete document that is not on disk yet.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(super) fn runtime_from_text(text: &str) -> Result<model::Config, LoadError> {
    let parts = [merge::Part::new(0, "<single>", text)];
    validate_expanded(source::Shape::SingleFile, &parts)
        .map(|(config, runtime)| runtime.unwrap_or(config))
}

#[cfg(any(test, feature = "openssl-inner-tls"))]
pub(super) fn validate(
    shape: source::Shape,
    parts: &[merge::Part<'_>],
) -> Result<model::Config, LoadError> {
    validate_expanded(shape, parts).map(|(config, _)| config)
}

/// The document as written, and the one the runtime uses when a bundled
/// credential expands to more than what is written. Both pass the schema.
fn validate_expanded(
    shape: source::Shape,
    parts: &[merge::Part<'_>],
) -> Result<(model::Config, Option<model::Config>), LoadError> {
    let table = merge::merge(parts).map_err(LoadError::Merge)?;
    let config = schema::parse_document(&table).map_err(LoadError::Schema)?;
    if shape == source::Shape::Directory && config.role == model::Role::Edge {
        return Err(LoadError::EdgeDirectory);
    }
    #[cfg(feature = "openssl-inner-tls")]
    if config.role == model::Role::Edge
        && let Some(full) = super::credential_bundle::expand(&table).map_err(LoadError::Credential)?
    {
        let runtime = schema::parse_document(&full).map_err(LoadError::Schema)?;
        return Ok((config, Some(runtime)));
    }
    Ok((config, None))
}

#[cfg(test)]
mod tests {
    use super::{LoadError, validate};
    use crate::config::v4::{merge, model, source};

    /// Minimal direct Edge body: no `[node]` ⇒ `Role::Edge` (contract §2.1).
    const EDGE_BODY: &str = "version = 4\nendpoint = \"direct://203.0.113.10:7443\"\n[credential]\nprivate = \"private-fixture\"\n[trust]\nnetwork = \"00112233445566778899aabbccddeeff\"\nroot-pin = \"trust-fixture\"\npolicy = \"policy-fixture\"\n";

    #[test]
    fn edge_written_as_directory_shards_is_refused_once_and_not_overwritten() {
        // Single file is the only legal Edge artifact (contract §1.3, §6.1).
        let single = validate(
            source::Shape::SingleFile,
            &[merge::Part::new(0, "<single>", EDGE_BODY)],
        );
        assert!(matches!(
            single,
            Ok(config) if config.role == model::Role::Edge
        ));

        // The same logical document split into one directory shard is
        // refused by the role guard, not merged or applied. The guard runs
        // after merge+schema on the Directory shape only; a Core config in
        // the same shape remains legal (covered by `mod.rs` tests).
        let split = validate(
            source::Shape::Directory,
            &[merge::Part::new(0, "edge.toml", EDGE_BODY)],
        );
        assert!(matches!(split, Err(LoadError::EdgeDirectory)));
    }
}
