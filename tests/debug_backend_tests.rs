//! Real Windows thread-backend tests for the v0.2 debugger foundation.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ce::engine::backend::{ProcessProvider, TargetIdentity};
use ce::engine::debug::SuspendedThread;
use ce::platform::windows::WindowsProcessProvider;
use windows::Win32::System::Threading::GetCurrentThreadId;

#[test]
fn windows_backend_enumerates_suspends_inspects_and_resumes_a_real_thread() {
    let running = Arc::new(AtomicBool::new(true));
    let progress = Arc::new(AtomicU64::new(0));
    let (thread_id_tx, thread_id_rx) = std::sync::mpsc::sync_channel(1);
    let worker_running = Arc::clone(&running);
    let worker_progress = Arc::clone(&progress);
    let worker = thread::spawn(move || {
        let thread_id = unsafe {
            // SAFETY: GetCurrentThreadId has no preconditions.
            GetCurrentThreadId()
        };
        thread_id_tx.send(thread_id).unwrap();
        while worker_running.load(Ordering::Acquire) {
            worker_progress.fetch_add(1, Ordering::AcqRel);
            std::hint::spin_loop();
        }
    });

    let outcome = std::panic::catch_unwind(|| {
        let thread_id = thread_id_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        wait_for_progress(&progress);
        let backend = WindowsProcessProvider.open(std::process::id()).unwrap();
        assert_identity_matches_current_process(&backend.identity());
        let debug = backend
            .debug_backend()
            .expect("Windows backend must expose debugger capabilities");
        let target_thread = debug
            .threads()
            .unwrap()
            .into_iter()
            .find(|candidate| candidate.id() == thread_id)
            .expect("worker thread must appear in the target snapshot");

        let suspended = SuspendedThread::acquire(target_thread).unwrap();
        let before = progress.load(Ordering::Acquire);
        let context = suspended.context().unwrap();
        assert_ne!(context.instruction_pointer, 0);
        assert_ne!(context.stack_pointer, 0);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(progress.load(Ordering::Acquire), before);
        suspended.resume().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while progress.load(Ordering::Acquire) == before && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(progress.load(Ordering::Acquire) > before);
    });

    running.store(false, Ordering::Release);
    worker.join().unwrap();
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

fn wait_for_progress(progress: &AtomicU64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while progress.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert!(progress.load(Ordering::Acquire) > 0);
}

fn assert_identity_matches_current_process(identity: &TargetIdentity) {
    assert_eq!(identity.pid, std::process::id());
    assert_ne!(identity.creation_time, 0);
}
