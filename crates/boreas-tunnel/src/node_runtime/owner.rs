//! One TUN and all worker lifetimes have exactly one long-lived owner.

use super::dispatch::{
    ConfirmedPacketPair, DISPATCH_QUANTUM, DispatchError, Dispatcher, MAX_DESTINATIONS,
    PendingPacket, RouteHandle, WorkerPackets,
};
use crate::{resource::Admission, socket_cancellation::SocketCancellation};
use boreas_tun::linux::{LinuxTunError, LinuxTunQueue};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Debug)]
pub enum OwnerError {
    Limit,
    Dispatch(DispatchError),
    Tun(LinuxTunError),
    WorkerPanic,
    Closed,
}
impl From<DispatchError> for OwnerError {
    fn from(value: DispatchError) -> Self {
        Self::Dispatch(value)
    }
}

struct Announcement {
    worker: u64,
    pair: ConfirmedPacketPair,
    current: Box<dyn Fn() -> bool + Send>,
    reply: SyncSender<Result<WorkerPackets, DispatchError>>,
}

/// Owned by one worker; it sends an opaque E2E-derived pair and waits for the
/// coordinator to install its channels. Bounded handshake wait includes owner
/// admission; dropping the owner or cancelling does not leave a detached worker.
pub struct WorkerRegistration {
    worker: u64,
    announcements: SyncSender<Announcement>,
    cancellation: Arc<SocketCancellation>,
    stopped: Arc<AtomicBool>,
}
impl WorkerRegistration {
    pub fn cancellation(&self) -> &Arc<SocketCancellation> {
        &self.cancellation
    }
    pub fn confirmed(
        &self,
        pair: ConfirmedPacketPair,
        current: impl Fn() -> bool + Send + 'static,
        deadline: Instant,
    ) -> Result<WorkerPackets, OwnerError> {
        let (reply, receive) = mpsc::sync_channel(1);
        self.announcements
            .try_send(Announcement {
                worker: self.worker,
                pair,
                current: Box::new(current),
                reply,
            })
            .map_err(|_| OwnerError::Limit)?;
        loop {
            if self.stopped.load(Ordering::Acquire) {
                return Err(OwnerError::Closed);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                self.cancellation.cancel();
                return Err(OwnerError::Closed);
            };
            match receive.recv_timeout(remaining.min(Duration::from_millis(10))) {
                Ok(Ok(packets)) => return Ok(packets),
                Ok(Err(error)) => return Err(error.into()),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.cancellation.cancel();
                    return Err(OwnerError::Closed);
                }
            }
        }
    }
}
impl Drop for WorkerRegistration {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

struct Task {
    cancellation: Arc<SocketCancellation>,
    stopped: Arc<AtomicBool>,
    join: JoinHandle<()>,
    route: Option<RouteHandle>,
    current: Option<Box<dyn Fn() -> bool + Send>>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerCounters {
    pub tun_read: u64,
    pub tun_written: u64,
    pub no_route: u64,
    pub queue_full: u64,
    pub denied: u64,
    pub retired_pending: u64,
}

/// The real TUN descriptor never crosses this owner boundary. No worker can
/// read another destination's packets or create another owner for the device.
pub struct RuntimeOwner {
    tun: LinuxTunQueue,
    dispatcher: Dispatcher,
    admission: Admission,
    announcements: Receiver<Announcement>,
    sender: SyncSender<Announcement>,
    tasks: BTreeMap<u64, Task>,
    next_worker: u64,
    pending: Option<PendingPacket>,
    counters: OwnerCounters,
}
impl RuntimeOwner {
    pub fn new(
        tun: LinuxTunQueue,
        local: Ipv4Addr,
        admission: Admission,
    ) -> Result<Self, OwnerError> {
        tun.set_nonblocking(true).map_err(OwnerError::Tun)?;
        let dispatcher = Dispatcher::new(local, tun.mtu())?;
        let (sender, announcements) = mpsc::sync_channel(MAX_DESTINATIONS);
        Ok(Self {
            tun,
            dispatcher,
            admission,
            announcements,
            sender,
            tasks: BTreeMap::new(),
            next_worker: 0,
            pending: None,
            counters: OwnerCounters::default(),
        })
    }

    /// The supplied task must use the shared cancellation observer on every
    /// redirect socket and bounded handshake. Thread count is charged before
    /// spawning, not after trusting a peer-provided identity.
    pub fn spawn(
        &mut self,
        run: impl FnOnce(WorkerRegistration) + Send + 'static,
    ) -> Result<u64, OwnerError> {
        self.reap()?;
        if self.tasks.len() >= MAX_DESTINATIONS {
            return Err(OwnerError::Limit);
        }
        let worker = self.next_worker.checked_add(1).ok_or(OwnerError::Limit)?;
        let cancellation = Arc::new(SocketCancellation::default());
        let stopped = Arc::new(AtomicBool::new(false));
        let registration = WorkerRegistration {
            worker,
            announcements: self.sender.clone(),
            cancellation: Arc::clone(&cancellation),
            stopped: Arc::clone(&stopped),
        };
        let join = thread::Builder::new()
            .name(format!("boreas-v3-{worker}"))
            .spawn(move || run(registration))
            .map_err(|_| OwnerError::Limit)?;
        self.tasks.insert(
            worker,
            Task {
                cancellation,
                stopped,
                join,
                route: None,
                current: None,
            },
        );
        self.next_worker = worker;
        Ok(worker)
    }

    pub fn cancel(&mut self, worker: u64) -> Result<(), OwnerError> {
        if let Some(task) = self.tasks.remove(&worker) {
            task.stopped.store(true, Ordering::Release);
            task.cancellation.cancel();
            if let Some(route) = task.route {
                self.dispatcher.retire(route);
            }
            task.join.join().map_err(|_| OwnerError::WorkerPanic)?;
        }
        Ok(())
    }

    fn reap(&mut self) -> Result<(), OwnerError> {
        let retired: Vec<_> = self
            .tasks
            .iter()
            .filter_map(|(id, task)| {
                (task.join.is_finished() || task.current.as_ref().is_some_and(|current| !current()))
                    .then_some(*id)
            })
            .collect();
        for id in retired {
            self.cancel(id)?;
        }
        Ok(())
    }

    fn admit(&mut self) {
        // Bounded independently from the queue capacity: constantly arriving
        // confirmations do not starve TUN traffic or authority polling.
        for _ in 0..DISPATCH_QUANTUM {
            let announcement = match self.announcements.try_recv() {
                Ok(value) => value,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            };
            let Some(task) = self.tasks.get_mut(&announcement.worker) else {
                let _ = announcement.reply.try_send(Err(DispatchError::Closed));
                continue;
            };
            if task.route.is_some() || !(announcement.current)() {
                task.cancellation.cancel();
                let _ = announcement
                    .reply
                    .try_send(Err(DispatchError::EpochMismatch));
                continue;
            }
            match self.dispatcher.install_confirmed(
                announcement.pair,
                &self.admission,
                Arc::clone(&task.cancellation),
            ) {
                Ok((route, packets)) => {
                    task.route = Some(route);
                    task.current = Some(announcement.current);
                    if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
                        announcement.reply.try_send(Ok(packets))
                    {
                        task.cancellation.cancel();
                        self.dispatcher.retire(route);
                    }
                }
                Err(error) => {
                    task.cancellation.cancel();
                    let _ = announcement.reply.try_send(Err(error));
                }
            }
        }
    }

    /// One bounded fair turn. No route is not a process failure. Invalid host
    /// traffic is counted and discarded; all TUN short writes remain errors.
    /// A TUN EAGAIN retains the same whole datagram and rechecks its epoch on
    /// the next turn before attempting delivery.
    pub fn tick(&mut self) -> Result<bool, OwnerError> {
        self.dispatcher.drain_wake();
        self.reap()?;
        self.admit();
        let mut advanced = false;
        for _ in 0..DISPATCH_QUANTUM {
            let Some(packet) = self.tun.try_read_packet().map_err(OwnerError::Tun)? else {
                break;
            };
            advanced = true;
            self.counters.tun_read = self.counters.tun_read.saturating_add(1);
            match self.dispatcher.dispatch(packet) {
                Ok(()) => (),
                Err(DispatchError::NoRoute | DispatchError::Closed) => {
                    self.counters.no_route = self.counters.no_route.saturating_add(1)
                }
                Err(DispatchError::QueueFull) => {
                    self.counters.queue_full = self.counters.queue_full.saturating_add(1)
                }
                Err(_) => self.counters.denied = self.counters.denied.saturating_add(1),
            }
        }
        for _ in 0..DISPATCH_QUANTUM {
            let pending = match self.pending.take() {
                Some(packet) => packet,
                None => match self.dispatcher.receive()? {
                    Some(packet) => packet,
                    None => break,
                },
            };
            let bytes = match self.dispatcher.pending_bytes(&pending) {
                Ok(bytes) => bytes,
                Err(_) => {
                    self.counters.retired_pending = self.counters.retired_pending.saturating_add(1);
                    continue;
                }
            };
            match self.tun.write_packet(bytes) {
                Ok(()) => {
                    advanced = true;
                    self.counters.tun_written = self.counters.tun_written.saturating_add(1);
                }
                Err(LinuxTunError::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    self.pending = Some(pending);
                    break;
                }
                Err(error) => return Err(OwnerError::Tun(error)),
            }
        }
        Ok(advanced)
    }

    /// Wait only after `tick` returned false. Incoming authenticated packets
    /// wake the owner immediately; the cap bounds authority/control polling.
    pub fn wait(&self, maximum: Duration) -> Result<(), OwnerError> {
        let mut fds = [
            libc::pollfd {
                fd: self.tun.as_raw_fd(),
                events: libc::POLLIN
                    | if self.pending.is_some() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            },
            libc::pollfd {
                fd: self.dispatcher.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: both initialized descriptors are borrowed from owned fields.
        let rc = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                2,
                maximum.min(Duration::from_millis(10)).as_millis() as i32,
            )
        };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(OwnerError::Tun(LinuxTunError::Io(error)));
            }
        }
        if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(OwnerError::Closed);
        }
        Ok(())
    }

    pub fn counters(&self) -> OwnerCounters {
        self.counters
    }
    pub fn worker_count(&self) -> usize {
        self.tasks.len()
    }
    pub fn route_count(&self) -> usize {
        self.dispatcher.route_count()
    }

    pub fn shutdown(&mut self) -> Result<(), OwnerError> {
        // Cancel all first; joining sequentially must not leave other worker
        // sockets live while authority/state resources are being torn down.
        for task in self.tasks.values() {
            task.stopped.store(true, Ordering::Release);
            task.cancellation.cancel();
        }
        self.dispatcher.remove_all();
        self.pending = None;
        let ids: Vec<_> = self.tasks.keys().copied().collect();
        let mut panic = false;
        for id in ids {
            if self.cancel(id).is_err() {
                panic = true;
            }
        }
        if panic {
            Err(OwnerError::WorkerPanic)
        } else {
            Ok(())
        }
    }
}
impl Drop for RuntimeOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
