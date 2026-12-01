//! Authenticated one-shot directory service. Parsing/network waits happen
//! outside the authority lock; only bounded verified ingestion/publication owns
//! it. Connection identity is not Core membership or route/lease permission.
use super::{
    authority::AuthorityService, control, control_wire::Operation, ingress::IngressHandler,
};
use crate::TunnelError;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
fn utc() -> Result<u64, TunnelError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_micros().try_into().ok())
        .ok_or(TunnelError::Poisoned)
}
/// Only Directory is served here. A network peer cannot invoke the public
/// Recovery listener, online signer, attachment countersigner or business
/// circuit merely by choosing a different authenticated operation byte.
pub fn directory_handler(authority: Arc<Mutex<AuthorityService>>) -> Arc<IngressHandler> {
    Arc::new(move |accepted, socket, guard| {
        control::serve_once(
            &mut accepted.session,
            socket,
            Instant::now() + Duration::from_secs(5),
            || guard.is_current(),
            |operation, objects| {
                if operation != Operation::Directory {
                    return Err(TunnelError::Poisoned);
                }
                let mut service = authority.lock().map_err(|_| TunnelError::Poisoned)?;
                let now = utc()?;
                service.ingest(&objects, now, Instant::now()).map_err(|error|{if std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("directory ingest error={error:?}");}TunnelError::from(error)})?;
                service.next_page(now).map_err(Into::into)
            },
        )?;
        Ok(())
    })
}
