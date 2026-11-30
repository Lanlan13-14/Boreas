#[test]
fn masks_consume_each_byte_once_and_refill_only_at_boundary() {
    let mut batch = MaskBatch::new();
    let mut calls = 0;
    for index in 0..(MASK_BATCH_BYTES / 4 + 1) {
        let mask = batch.take_with(10, |dst| {
            calls += 1;
            for (i, byte) in dst.iter_mut().enumerate() {
                *byte = (i % 251) as u8;
            }
            Ok(())
        }).unwrap();
        let start = index * 4 % MASK_BATCH_BYTES;
        assert_eq!(mask, std::array::from_fn(|i| ((start + i) % 251) as u8));
        assert_eq!(calls, if index == MASK_BATCH_BYTES / 4 { 2 } else { 1 });
        assert!(batch.bytes[..batch.next].iter().all(|&byte| byte == 0));
    }
}

#[test]
fn mask_refill_partial_failure_discards_every_byte_and_retries_fresh() {
    let mut batch = MaskBatch::new();
    for _ in 0..2 {
        assert_eq!(batch.take_with(10, |dst| {
            dst[..17].fill(0xaa);
            Err(EntropyError::Unavailable)
        }), Err(EntropyError::Unavailable));
        assert_eq!(batch.next, MASK_BATCH_BYTES);
        assert!(batch.bytes.iter().all(|&byte| byte == 0));
    }
    assert_eq!(batch.take_with(10, |dst| { dst.fill(0xbb); Ok(()) }).unwrap(), [0xbb; 4]);
    batch.discard();
    assert_eq!(batch.next, MASK_BATCH_BYTES);
    assert!(batch.bytes.iter().all(|&byte| byte == 0));
}

#[test]
fn pid_change_discards_inherited_masks_before_entropy_failure() {
    let mut batch = MaskBatch::new();
    assert_eq!(batch.take_with(10, |dst| { dst.fill(0xaa); Ok(()) }).unwrap(), [0xaa; 4]);
    assert!(batch.next < MASK_BATCH_BYTES);
    assert_eq!(batch.take_with(11, |_| Err(EntropyError::Unavailable)), Err(EntropyError::Unavailable));
    assert_eq!(batch.pid, 11);
    assert_eq!(batch.next, MASK_BATCH_BYTES);
    assert!(batch.bytes.iter().all(|&byte| byte == 0));
    assert_eq!(batch.take_with(11, |dst| { dst.fill(0xbb); Ok(()) }).unwrap(), [0xbb; 4]);
}

#[test]
fn reentrant_mask_access_fails_closed() {
    MASKS.with(|cache| {
        let _borrow = cache.borrow_mut();
        assert_eq!(random_mask32(), Err(EntropyError::Unavailable));
    });
    random_mask32().unwrap();
}

#[test]
fn generic_entropy_calls_never_consume_mask_cache_or_fall_back_to_it() {
    MASKS.with(|cache| {
        let mut cache = cache.borrow_mut();
        cache.pid = std::process::id();
        cache.bytes.fill(0x99);
        cache.next = 0;
    });
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) { FORCE_ENTROPY_FAILURE.with(|fail| fail.set(false)); }
    }
    let _reset = Reset;
    FORCE_ENTROPY_FAILURE.with(|fail| fail.set(true));
    let mut out = [0x55; 32];
    assert_eq!(fill(&mut out), Err(EntropyError::Unavailable));
    assert_eq!(random_array::<4>(), Err(EntropyError::Unavailable));
    assert_eq!(random_array::<16>(), Err(EntropyError::Unavailable));
    assert_eq!(random_array::<32>(), Err(EntropyError::Unavailable));
    fill(&mut []).unwrap();
    MASKS.with(|cache| assert_eq!(cache.borrow().next, 0));
    FORCE_ENTROPY_FAILURE.with(|fail| fail.set(false));
    fill(&mut out).unwrap();
    random_array::<16>().unwrap();
    MASKS.with(|cache| {
        let mut cache = cache.borrow_mut();
        assert_eq!(cache.next, 0);
        cache.discard();
    });
}

#[test]
fn concurrent_mask_encoders_have_independent_batches() {
    let workers: Vec<_> = (1u8..=8).map(|id| std::thread::spawn(move || {
        MASKS.with(|cache| {
            let mut cache = cache.borrow_mut();
            cache.pid = std::process::id();
            cache.bytes.fill(id);
            cache.next = 0;
        });
        for _ in 0..MASK_BATCH_BYTES / 4 {
            assert_eq!(random_mask32().unwrap(), [id; 4]);
        }
        // Boundary refill uses real OS entropy. Never require two 32-bit
        // values to differ: legitimate collisions must not cause flaky tests.
        for _ in 0..1024 { random_mask32().unwrap(); }
    })).collect();
    for worker in workers { worker.join().unwrap(); }
}

#[cfg(target_os = "linux")]
#[test]
fn mask_cache_is_invalidated_after_real_fork() {
    // Isolate fork from the other concurrently executing tests and their locks.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "csprng::tests::mask_cache_fork_probe", "--ignored", "--test-threads=1"])
        .env("BOREAS_MASK_FORK_PROBE", "1")
        .status().unwrap();
    assert!(status.success());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked in an isolated subprocess by mask_cache_is_invalidated_after_real_fork"]
fn mask_cache_fork_probe() {
    assert_eq!(std::env::var("BOREAS_MASK_FORK_PROBE").as_deref(), Ok("1"));
    random_mask32().unwrap();
    let parent_pid = std::process::id();
    let parent_next = MASKS.with(|cache| cache.borrow().next);
    // SAFETY: test-only fork in a dedicated subprocess, with no cache borrow
    // across fork. The child never unwinds or executes inherited destructors;
    // it exercises only the mask source and terminates using _exit.
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        let child_pid = std::process::id();
        let inherited = MASKS.with(|cache| {
            let cache = cache.borrow();
            cache.pid == parent_pid && cache.next == parent_next
        });
        let refreshed = random_mask32().is_ok() && MASKS.with(|cache| {
            let cache = cache.borrow();
            cache.pid == child_pid && cache.next == 4
        });
        // SAFETY: child exits without invoking Rust or inherited cleanup.
        unsafe { libc::_exit(if inherited && refreshed { 0 } else { 1 }) };
    }
    let mut status = 0;
    // SAFETY: child is the positive PID returned by fork; status is writable.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    MASKS.with(|cache| {
        let cache = cache.borrow();
        assert_eq!(cache.pid, parent_pid);
        assert_eq!(cache.next, parent_next);
    });
}
