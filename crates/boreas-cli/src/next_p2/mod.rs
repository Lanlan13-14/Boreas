//! Isolated P2–P5 module island (declared once by orchestrator).
pub mod atomic_store;
pub mod enroll_client_core;
pub mod invite_link;
pub mod enroll_state_machine;
pub mod revocation_hold;
pub mod session_revoke_registry;
#[cfg(all(test, feature = "openssl-inner-tls"))]
mod integration_flow_tests;
pub mod server_issuer;
pub mod wire_codec;
pub mod revoke_envelope;
pub mod online_issuer_trust;
pub mod enroll_session_sim;
pub mod psk_transport;
pub mod invite_service_loop;
pub mod online_invite_runtime;
pub mod local_ban_list;
