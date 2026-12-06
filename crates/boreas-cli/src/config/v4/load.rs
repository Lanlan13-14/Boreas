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
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => fmt::Display::fmt(error, f),
            Self::Merge(error) => fmt::Display::fmt(error, f),
            Self::Schema(error) => fmt::Display::fmt(error, f),
            Self::EdgeDirectory => {
                f.write_str("E_DIR_EDGE_SINGLE_FILE: Edge requires a single file")
            }
        }
    }
}

pub(super) struct Loaded {
    pub(super) config: model::Config,
    pub(super) shape: source::Shape,
    pub(super) shards: usize,
    pub(super) ignored_entries: usize,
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
    let config = validate(loaded.shape(), &parts)?;
    Ok(Loaded {
        config,
        shape: loaded.shape(),
        shards: parts.len(),
        ignored_entries: loaded.ignored_entries(),
    })
}

pub(super) fn validate(
    shape: source::Shape,
    parts: &[merge::Part<'_>],
) -> Result<model::Config, LoadError> {
    let table = merge::merge(parts).map_err(LoadError::Merge)?;
    let config = schema::parse_document(&table).map_err(LoadError::Schema)?;
    if shape == source::Shape::Directory && config.role == model::Role::Edge {
        return Err(LoadError::EdgeDirectory);
    }
    Ok(config)
}
