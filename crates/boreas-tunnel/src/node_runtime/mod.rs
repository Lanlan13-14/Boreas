//! Single-owner multi-destination packet dispatch for the v3 node runtime.
//!
//! This module owns no signing keys and creates no authorization. A circuit's
//! pair is captured from its completed E2E confirmation; authority/attachment
//! epoch validation remains the caller's responsibility before installation and
//! on every worker turn. Epoch changes fence and discard, never migrate queues.

pub mod attachment;
pub mod authority;
pub mod bootstrap;
pub mod business;
mod catalog;
pub mod control;
pub mod control_owner;
pub mod control_service;
pub mod control_wire;
pub mod directory_sync;
pub mod dispatch;
pub mod identity;
pub mod ingress;
pub mod node;
pub mod owner;
pub mod publication;
pub mod receive_lanes;
pub mod recovery;
pub mod relay;
pub mod routing;
pub mod signed_directory;
mod wake;
pub mod worker;
