//! Isolated P2–P5 module island (declared once by orchestrator).
pub mod atomic_store;
pub mod enroll_client_core;
pub mod invite_link;
pub mod enroll_state_machine;
pub mod revocation_hold;
pub mod session_revoke_registry;
#[cfg(all(test, feature = "openssl-inner-tls"))]
mod integration_flow_tests;
