use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn configure_test_state() {
    let state_dir = workspace_root()
        .join("target")
        .join("test-state")
        .join(std::process::id().to_string());
    ce::state::configure(&state_dir);
}

#[allow(dead_code)]
pub fn test_target_exe(name: &str) -> PathBuf {
    let target_dir = std::env::var_os("CE_TEST_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("test_target").join("target3"));
    target_dir.join("release").join(format!("{}.exe", name))
}

#[allow(dead_code)]
pub fn i686_test_target_exe(name: &str) -> PathBuf {
    let target_dir = std::env::var_os("CE_I686_TEST_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("test_target").join("target-i686"));
    target_dir
        .join("i686-pc-windows-msvc")
        .join("release")
        .join(format!("{name}.exe"))
}

pub fn unique_output_path(prefix: &str, extension: &str) -> PathBuf {
    let output_dir = workspace_root().join("test_output");
    std::fs::create_dir_all(&output_dir).expect("failed to create test_output directory");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);

    output_dir.join(format!(
        "{}_{}_{}_{}.{}",
        prefix,
        std::process::id(),
        nanos,
        counter,
        extension.trim_start_matches('.')
    ))
}

pub struct ManagedChild {
    child: Child,
    cleanup_paths: Vec<PathBuf>,
}

impl ManagedChild {
    pub fn spawn_with_cleanup(
        command: &mut Command,
        cleanup_paths: impl IntoIterator<Item = PathBuf>,
    ) -> std::io::Result<Self> {
        command.spawn().map(|child| Self {
            child,
            cleanup_paths: cleanup_paths.into_iter().collect(),
        })
    }
}

impl Deref for ManagedChild {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for path in &self.cleanup_paths {
            let _ = std::fs::remove_file(path);
        }
    }
}
