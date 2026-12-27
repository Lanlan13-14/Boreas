//! Sole-owner scheduling seam for authenticated Next sessions. BUSINESS pipe
//! bytes are ciphertext, not a packet authorization. The lifecycle owner must
//! install fresh attachment/address evidence and deliver revocations to guard().

pub use crate::v4_session_io::Readiness;
use crate::{
    v4_admission::{AdmissionGuard, MonoTime},
    v4_attach_session::AttachmentEvidenceSeal,
    v4_business_pipe::{BusinessPipe, BusinessPipeOwner},
    v4_credit::Lane,
    v4_hello_exchange::VerifiedHelloExchange,
    v4_session_bridge::{BridgeError, BridgeHandoff, Event, SessionBridge},
    v4_session_policy::LocalCoreTarget,
    v4_stream::StreamId,
    ws::WsKeepaliveInterval,
};
use boreas_proto::v4::open::StreamOpen;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub use crate::v4_session_bridge::{BridgeError as SessionError, Event as SessionEvent};

/// Serializes all session frames and pipe pumping. Never construct a second
/// owner for the same exchange. On failure/drop every worker is fenced.
pub struct BusinessSession {
    bridge: SessionBridge,
    workers: BTreeMap<StreamId, BusinessPipeOwner>,
    /// Present only when this session was adopted from a completed Edge ATTACH.
    /// A value built with [`Self::new`] has no attachment evidence and cannot
    /// pretend otherwise. The seal is never logged.
    attachment: Option<AttachmentEvidenceSeal>,
    reset_code: u16,
    failed: bool,
    mono_floor: MonoTime,
    /// A worker pipe moved bytes since `take_progress`.
    pumped: bool,
}
impl BusinessSession {
    /// Address transactions use this same serialized owner; this does not
    /// confer address authority or bypass admission/credit rechecks.
    #[cfg(target_os = "linux")]
    pub(crate) fn bridge_for_address(
        &mut self,
        now: MonoTime,
    ) -> Result<&mut SessionBridge, SessionError> {
        self.check_time(now)?;
        Ok(&mut self.bridge)
    }

    pub fn new(
        exchange: VerifiedHelloExchange,
        guard: AdmissionGuard,
        target: LocalCoreTarget,
        keepalive: WsKeepaliveInterval,
        refusal_code: u16,
        reset_code: u16,
    ) -> Result<Self, SessionError> {
        Ok(Self {
            bridge: SessionBridge::new(exchange, guard, target, keepalive, refusal_code)?,
            workers: BTreeMap::new(),
            attachment: None,
            reset_code,
            failed: false,
            pumped: false,
            mono_floor: MonoTime::from_millis(0),
        })
    }
    /// Adopt the attachment owner's exact serialized transport, dispatch and
    /// ledger after its external buffers have quiesced. `seal` must be the
    /// token minted by that same owner; this rejects it unless its peer and
    /// exporter binding are the peer and exporter of the moved transport.
    /// On failure the entire bundle, including the seal, is returned for
    /// continued pumping; it is never silently dropped. The lifecycle owner
    /// still supplies revocations and current authorization.
    #[allow(clippy::result_large_err)]
    pub(crate) fn from_handoff(
        handoff: BridgeHandoff,
        seal: AttachmentEvidenceSeal,
        refusal_code: u16,
        reset_code: u16,
        mono_floor: MonoTime,
    ) -> Result<Self, (BridgeError, Box<BridgeHandoff>, AttachmentEvidenceSeal)> {
        if !handoff_matches_seal(&handoff, &seal) {
            return Err((BridgeError::Protocol, Box::new(handoff), seal));
        }
        match SessionBridge::from_handoff(handoff, refusal_code) {
            Ok(bridge) => Ok(Self {
                bridge,
                workers: BTreeMap::new(),
                attachment: Some(seal),
                reset_code,
                failed: false,
                pumped: false,
                mono_floor,
            }),
            Err((error, handoff)) => Err((error, handoff, seal)),
        }
    }

    /// The sealed Edge attachment evidence, when this session was adopted from
    /// a completed ATTACH owner. Absent for a session built with [`Self::new`].
    #[must_use]
    pub fn attachment_evidence(&self) -> Option<&AttachmentEvidenceSeal> {
        self.attachment.as_ref()
    }

    /// Whether this session carries an ATTACH seal. A sealed session can only
    /// be authorized against trusted UTC through the `*_authorized` entries.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.attachment.is_some()
    }

    fn check_time(&mut self, now: MonoTime) -> Result<(), SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        if now < self.mono_floor
            || now >= self.bridge.guard_mut().expires_at()
            || !matches!(
                self.bridge.guard_mut().status(),
                crate::v4_admission::AdmissionStatus::Live
            )
        {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        self.mono_floor = now;
        Ok(())
    }

    pub fn is_business(&self, id: StreamId) -> bool {
        self.bridge.lane(id) == Some(Lane::Business)
    }

    /// Whether `id` is a currently tracked ADDRESS lane on this same bridge.
    pub fn is_address(&self, id: StreamId) -> bool {
        self.bridge.lane(id) == Some(Lane::Address)
    }

    /// Reset an ADDRESS stream through the serialized bridge owner. Unlike
    /// `reset`, this rejects BUSINESS lanes so an ADDRESS owner cannot touch
    /// another lane's worker.
    pub fn reset_address(&mut self, id: StreamId, code: u16) -> Result<(), SessionError> {
        if !self.is_address(id) {
            return Err(BridgeError::Authorization);
        }
        self.bridge.reset(id, code)
    }
    /// Apply a fully verified `Renew` -> `SignedAck` -> `AckResult` successor
    /// lease bundle to this sealed session: re-verifies the signed certificate
    /// and use permit against this session's guard, installs the new dynamic
    /// address proof in the guard, and atomically advances the seal's lease epoch.
    /// Same ATTACH grant and channel binding are preserved.
    pub fn renew_dynamic_lease(
        &mut self,
        bundle: &crate::v4_attach_session::OwnedDynamicLeaseBundle,
        now_us: u64,
        now: MonoTime,
    ) -> Result<(), SessionError> {
        self.check_time(now)?;
        if !self.check_authorized(now, now_us)? {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        let Some(seal) = self.attachment.as_ref() else {
            return Err(BridgeError::Authorization);
        };
        let grant = seal.grant().clone();
        // 1. Verify the Core-signed lease certificate, derive the exact use permit,
        //    and cross-check the Core's committed `AckResult` bytes.
        let lease = boreas_pki::v4_dynamic_lease::verify_envelope(
            &bundle.certificate,
            &bundle.core,
            &bundle.directory,
            &grant,
            now_us,
        )
        .map_err(|_| BridgeError::Authorization)?;
        let permit = boreas_pki::v4_dynamic_lease::verify_dynamic_use_permit(&lease, &grant, now_us)
            .map_err(|_| BridgeError::Authorization)?;
        let commit = crate::v4_attach_session::CommittedLeaseBinding::from_verified(&lease, &permit);
        if commit != bundle.commit || bundle.revoked || bundle.fenced {
            return Err(BridgeError::Authorization);
        }
        let _ack = crate::v4_attach_session::AddressLeaseAck::from_ack_result(
            &bundle.ack_result,
            &lease,
            &permit,
        )
        .map_err(|_| BridgeError::Authorization)?;
        // 2. Compute the guard's dynamic AddressProof from permit + session monotonic clock.
        let now_us_safe = now_us.max(1);
        if permit.validity().1 <= now_us_safe || permit.validity().0 > now_us_safe {
            return Err(BridgeError::Authorization);
        }
        let rem_ms = (permit.validity().1 - now_us_safe) / 1_000;
        let valid_until = now.checked_add_millis(rem_ms).ok_or(BridgeError::Authorization)?;
        let proof = crate::v4_admission::AddressProof {
            mode: crate::v4_admission::AddressMode::Dynamic,
            auth_epoch: crate::v4_admission::AuthEpoch::from_raw(grant.access_epoch()).ok_or(BridgeError::Authorization)?,
            attach_epoch: crate::v4_admission::AttachEpoch::from_raw(grant.attach_epoch()).ok_or(BridgeError::Authorization)?,
            epoch: crate::v4_admission::AddressEpoch::from_raw(permit.lease_epoch()).ok_or(BridgeError::Authorization)?,
            address_ref: crate::v4_admission::AddressRef::from_bytes(permit.lease_id()).ok_or(BridgeError::Authorization)?,
            valid_until,
            address: permit.address(),
        };
        // 3. Install in guard first, then atomically rebind the seal's dynamic permit.
        self.bridge
            .guard_mut()
            .install_address(proof, now)
            .map_err(|_| BridgeError::Authorization)?;
        if let Some(seal) = self.attachment.as_mut() {
            seal.rebind_dynamic(permit, proof)
                .map_err(|_| BridgeError::Authorization)?;
        }
        Ok(())
    }

    pub fn guard(&mut self) -> &mut AdmissionGuard {
        self.bridge.guard_mut()
    }
    pub fn open(&mut self, request: StreamOpen, now: MonoTime) -> Result<StreamId, SessionError> {
        self.check_time(now)?;
        self.bridge.open(request, now)
    }
    /// Adopt an already admitted BUSINESS stream exactly once. The caller
    /// must limit worker threads independently and start the handshake promptly.
    /// The returned raw pipe is ciphertext transport only; never grant it to
    /// untrusted callers or bypass BusinessCrypto and PacketAuthority.
    ///
    /// Monotonic only: this cannot prove a sealed UTC window current. It is
    /// kept for owners of unsealed sessions; [`BusinessRuntime`](crate::v4_business_runtime::BusinessRuntime)
    /// never calls it for a sealed session, whose owner must use
    /// [`Self::adopt_authorized`] so the worker start is bound to trusted UTC.
    pub fn adopt(&mut self, id: StreamId, deadline: Instant) -> Result<BusinessPipe, SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        if self.workers.contains_key(&id) || self.workers.len() >= 64 {
            return Err(BridgeError::Busy);
        }
        let (owner, pipe) = BusinessPipeOwner::new(&self.bridge, id, deadline)?;
        self.workers.insert(id, owner);
        Ok(pipe)
    }
    /// One fair turn over all workers and at most one session event. Non-business
    /// events are returned to the caller; they are never discarded. On FIN/RST
    /// the associated worker is fenced, even if encrypted bytes remain queued.
    ///
    /// A session adopted from an ATTACH seal has UTC windows this method cannot
    /// see. It fails closed instead of treating the monotonic clock as UTC;
    /// the runtime must call [`Self::poll_authorized`].
    ///
    /// The refusal is permanent, as every authorization refusal is: the owner
    /// chose an entry that cannot authorize a sealed session, and a later
    /// "trusted" instant must not revive it. Callers that may hold either kind
    /// of session must branch on [`Self::is_sealed`] first. That choice is a
    /// pure authorization decision, so it never touches the monotonic floor
    /// and never reads the transport; an unsealed session is unaffected.
    pub fn poll(&mut self, now: MonoTime) -> Result<Option<SessionEvent>, SessionError> {
        if self.is_sealed() {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        self.poll_authorized(now, 0)
    }

    /// One turn with a trusted UTC instant for every sealed validity window.
    ///
    /// `now_us` is trusted UTC microseconds in the signed-object domain. It is
    /// never derived from `now`, and the two clocks are never compared with
    /// each other. A session without attachment evidence ignores `now_us`.
    /// A sealed session fails closed unless the grant, permit, assignment,
    /// initial access, operational Core and network policy are all current,
    /// including a window whose `not_before` is zero.
    pub fn poll_authorized(
        &mut self,
        now: MonoTime,
        now_us: u64,
    ) -> Result<Option<SessionEvent>, SessionError> {
        let utc = self.check_authorized(now, now_us)?;
        if !utc {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        if !self.workers.is_empty() {
            use crate::v4_admission::{Class, State};
            let guard = self.bridge.guard_mut();
            let authorized = match guard.class() {
                Class::Device { .. } | Class::Group { .. } => {
                    // A sealed handoff must still name this guard's current
                    // attachment and address. No seal, no business data.
                    matches!(guard.attachment_state(now), State::Current(_))
                        && matches!(guard.address_state(now), State::Current(_))
                        && self
                            .attachment
                            .as_ref()
                            .is_some_and(|seal| guard_matches_seal(guard, seal, now))
                }
                // Core-to-Core relay is a different authorization. It is never
                // satisfied by Edge attachment evidence, sealed or otherwise.
                Class::Core { .. } => self.attachment.is_none() && guard.has_current_relay(now),
                _ => false,
            };
            if !authorized {
                self.failed = true;
                self.workers.clear();
                return Err(BridgeError::Authorization);
            }
        }
        let result = self.poll_inner(now);
        if result.is_err() {
            self.failed = true;
            self.workers.clear();
        }
        result
    }

    /// Monotonic admission plus sealed UTC containment, as one decision.
    ///
    /// Returns `Ok(true)` when the session may proceed at `(now, now_us)`:
    /// `check_time` already failed the session closed on a dead monotonic
    /// admission, and `Ok(false)` means only that a sealed window does not
    /// contain `now_us`. The caller decides whether that is terminal, and is
    /// the one that sets `failed`. An unsealed session ignores `now_us`.
    fn check_authorized(&mut self, now: MonoTime, now_us: u64) -> Result<bool, SessionError> {
        self.check_time(now)?;
        Ok(self
            .attachment
            .as_ref()
            .is_none_or(|seal| seal.poll_authorized(now_us)))
    }

    /// [`Self::adopt`] for a sealed session: the BUSINESS worker may start
    /// only while the sealed grant, permit, assignment, initial access,
    /// operational Core and network policy all contain trusted UTC `now_us`.
    /// `now_us` is never derived from `now`. An expired or not-yet-valid seal
    /// fails the whole session closed before any worker thread exists; an
    /// unsealed session ignores `now_us`.
    pub fn adopt_authorized(
        &mut self,
        id: StreamId,
        deadline: Instant,
        now: MonoTime,
        now_us: u64,
    ) -> Result<BusinessPipe, SessionError> {
        if !self.check_authorized(now, now_us)? {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        self.adopt(id, deadline)
    }
    fn poll_inner(&mut self, now: MonoTime) -> Result<Option<Event>, BridgeError> {
        let event = self.bridge.poll(now)?;
        // Give control events to the owner before pumping queued BUSINESS
        // bytes; the owner may need to commit a revocation first.
        let worker_event = match event.as_ref() {
            Some(Event::DataReady { id } | Event::Fin { id } | Event::Reset { id, .. }) => {
                self.workers.contains_key(id)
            }
            _ => false,
        };
        if event.is_some() && !worker_event {
            return Ok(event);
        }
        if let Some(Event::Fin { id } | Event::Reset { id, .. }) = event.as_ref()
            && let Some(owner) = self.workers.remove(id)
        {
            drop(owner);
            if matches!(&event, Some(Event::Fin { .. })) {
                self.bridge.reset(*id, self.reset_code)?;
            }
        }
        let ids: Vec<_> = self.workers.keys().copied().collect();
        for id in ids {
            let closed = self
                .workers
                .get(&id)
                .is_some_and(BusinessPipeOwner::is_closed);
            if closed {
                self.workers.remove(&id);
                self.bridge.reset(id, self.reset_code)?;
                continue;
            }
            let owner = self.workers.get_mut(&id).ok_or(BridgeError::Closed)?;
            match owner.pump(&mut self.bridge, now) {
                Ok(moved) => self.pumped |= moved,
                Err(BridgeError::Closed) if owner.is_closed() => {
                    self.workers.remove(&id);
                    self.bridge.reset(id, self.reset_code)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(event)
    }
    pub fn read(
        &mut self,
        id: StreamId,
        out: &mut [u8],
        now: MonoTime,
    ) -> Result<usize, SessionError> {
        self.check_time(now)?;
        if self.workers.contains_key(&id) || self.bridge.lane(id) == Some(Lane::Business) {
            return Err(BridgeError::Authorization);
        }
        self.bridge.read(id, out, now)
    }
    pub fn write(
        &mut self,
        id: StreamId,
        data: &[u8],
        now: MonoTime,
    ) -> Result<usize, SessionError> {
        self.check_time(now)?;
        if self.workers.contains_key(&id) || self.bridge.lane(id) == Some(Lane::Business) {
            return Err(BridgeError::Authorization);
        }
        self.bridge.write(id, data, now)
    }
    pub fn reset(&mut self, id: StreamId, code: u16) -> Result<(), SessionError> {
        self.workers.remove(&id);
        self.bridge.reset(id, code)
    }
    pub fn finish(&mut self, id: StreamId, now: MonoTime) -> Result<(), SessionError> {
        self.check_time(now)?;
        if self.workers.contains_key(&id) {
            return Err(BridgeError::Busy);
        }
        self.bridge.finish(id, now)
    }
    pub fn reap(&mut self, id: StreamId) -> bool {
        self.bridge.reap(id)
    }
    /// Whether frames or worker bytes moved since the last call. An owner must
    /// not idle-wait after a turn that made progress.
    pub fn take_progress(&mut self) -> bool {
        self.bridge.take_progress() | std::mem::take(&mut self.pumped)
    }

    /// What to poll for before another turn can do anything new.
    pub fn readiness(&self, now: Instant) -> Readiness {
        let mut readiness = self.bridge.readiness(now);
        readiness.ready |= self.failed;
        readiness
    }

    pub fn wait(&mut self, duration: Duration) -> Result<(), SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        let result = self.bridge.wait(duration);
        if result.is_err() {
            self.failed = true;
            self.workers.clear();
        }
        result
    }
    pub fn shutdown(&mut self) {
        self.failed = true;
        self.workers.clear();
    }
}
impl Drop for BusinessSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The moved transport must be the session the seal was minted for. The
/// exporter bytes are compared in place and never copied into an error.
fn handoff_matches_seal(handoff: &BridgeHandoff, seal: &AttachmentEvidenceSeal) -> bool {
    use boreas_pki::v4_attach::ChannelBinding;
    let Some(exporter) = handoff.io.channel_binding() else {
        return false;
    };
    let peer = seal.peer();
    handoff.io.peer_identity() == (peer.node_id(), peer.identity_generation())
        && handoff.io.peer_role() == peer.role()
        && handoff.io.peer_core() == peer.core_id()
        && ChannelBinding::from_exporter(exporter) == seal.channel_binding()
}

/// The seal must describe exactly the attachment and address currently
/// installed in this guard, and still be inside its own validity window.
fn guard_matches_seal(
    guard: &AdmissionGuard,
    seal: &AttachmentEvidenceSeal,
    now: MonoTime,
) -> bool {
    use crate::v4_admission::State;
    let grant = seal.grant();
    let address = seal.address();
    matches!(guard.attachment_state(now), State::Current(view)
        if view.epoch.raw() == grant.attach_epoch())
        && matches!(guard.address_state(now), State::Current(view)
            if view.mode == address.mode
                && view.address_ref == address.address_ref
                && view.address == address.address
                && view.epoch == address.epoch
                && view.expires_at == address.valid_until)
        && now < address.valid_until
}

#[cfg(test)]
#[path = "v4_business_session_tests.rs"]
mod tests;
