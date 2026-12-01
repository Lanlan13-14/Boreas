//! Private business worker wire seam.
//!
//! Kept as a separate file so future circuit operation frames can be added
//! without changing the public orchestration API. Current business ingress is
//! selected by authenticated session policy and enters E2E circuit setup
//! directly; no legacy diagnostic loop or unverified operation byte is used.
