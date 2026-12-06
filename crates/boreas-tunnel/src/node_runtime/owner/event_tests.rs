use super::*;

fn readable(wake: &super::super::wake::Wake) -> bool {
    let mut fd = libc::pollfd { fd: wake.fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: initialized descriptor borrows the live eventfd.
    assert!(unsafe { libc::poll(&mut fd, 1, 0) } >= 0);
    fd.revents & libc::POLLIN != 0
}

#[test]
fn submitted_task_wakes_parked_owner_before_reply() {
    let (sender, receiver) = mpsc::sync_channel(1);
    let wake = super::super::wake::Wake::new().unwrap();
    let handle = RuntimeHandle { sender, owner_wake: wake.clone() };
    let caller = thread::spawn(move || handle.submit(|_| {}, Instant::now() + Duration::from_secs(2)));
    let request = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
    // Publication precedes notify; wait on the real descriptor, not a sleep.
    let mut fd = libc::pollfd { fd: wake.fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: descriptor remains owned throughout the bounded wait.
    assert_eq!(unsafe { libc::poll(&mut fd, 1, 1000) }, 1);
    assert!(readable(&wake));
    request.reply.send(Ok(1)).unwrap();
    assert_eq!(caller.join().unwrap().unwrap(), 1);
    wake.drain();
    assert!(!readable(&wake));
}

#[test]
fn full_or_closed_submission_does_not_issue_spurious_wake() {
    let (sender, receiver) = mpsc::sync_channel(0);
    let wake = super::super::wake::Wake::new().unwrap();
    let handle = RuntimeHandle { sender, owner_wake: wake.clone() };
    assert!(handle.submit(|_| {}, Instant::now() + Duration::from_secs(1)).is_err());
    assert!(!readable(&wake));
    drop(receiver);
    assert!(handle.submit(|_| {}, Instant::now() + Duration::from_secs(1)).is_err());
    assert!(!readable(&wake));
}
