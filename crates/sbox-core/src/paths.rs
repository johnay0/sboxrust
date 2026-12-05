//! Where sboxrust keeps its data and looks for the sing-box core.

use std::path::{Path, PathBuf};

pub const CORE_NAME: &str = if cfg!(windows) {
    "sing-box.exe"
} else {
    "sing-box"
};

/// The data directory: `--data-dir`/`SBOXRUST_DATA_DIR`, a `data` folder next to the executable when a
/// `portable` marker file is there, else the platform's config directory. Always absolute: the core runs in
/// another folder, so relative paths in its command line would point elsewhere.
pub fn data_dir(override_dir: Option<&Path>) -> PathBuf {
    crate::util::absolute(&data_dir_as_given(override_dir))
}

fn data_dir_as_given(override_dir: Option<&Path>) -> PathBuf {
    if let Some(d) = override_dir {
        return d.to_path_buf();
    }
    if let Some(d) = std::env::var_os("SBOXRUST_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(exe_dir) = exe_dir()
        && exe_dir.join("portable").exists()
    {
        return exe_dir.join("data");
    }
    directories::ProjectDirs::from("", "", "sboxrust")
        .map(|p| p.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("sboxrust-data"))
}

pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
}

/// Candidate core locations, in order: the configured path, the managed copy in the data directory (written by
/// the updater), next to the executable (release bundles), `../Resources` on macOS bundles, then `PATH`.
pub fn find_core(configured: &str, data_dir: &Path) -> Option<PathBuf> {
    find_core_as_given(configured, data_dir).map(|p| crate::util::absolute(&p))
}

fn find_core_as_given(configured: &str, data_dir: &Path) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(configured.trim());
        return p.is_file().then_some(p);
    }
    let mut candidates = vec![managed_core(data_dir)];
    if let Some(d) = exe_dir() {
        candidates.push(d.join(CORE_NAME));
        candidates.push(d.join("core").join(CORE_NAME));
        candidates.push(d.join("../Resources").join(CORE_NAME));
    }
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|d| d.join(CORE_NAME)));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Where the core updater installs sing-box.
pub fn managed_core(data_dir: &Path) -> PathBuf {
    data_dir.join("core").join(CORE_NAME)
}

/// Where the core in use comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreOrigin {
    /// Shipped next to sboxrust in the release package.
    Bundled,
    /// Downloaded by sboxrust into the data folder.
    Downloaded,
    /// Set in Settings → Core.
    Custom,
    /// Found on PATH.
    System,
}

impl CoreOrigin {
    pub fn label(self) -> &'static str {
        match self {
            CoreOrigin::Bundled => "bundled",
            CoreOrigin::Downloaded => "downloaded",
            CoreOrigin::Custom => "custom path",
            CoreOrigin::System => "from PATH",
        }
    }
}

/// The core shipped next to the executable (or in `../Resources` of a macOS bundle), if any.
pub fn bundled_core() -> Option<PathBuf> {
    let d = exe_dir()?;
    [
        d.join(CORE_NAME),
        d.join("core").join(CORE_NAME),
        d.join("../Resources").join(CORE_NAME),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

pub fn core_origin(core: &Path, configured: &str, data_dir: &Path) -> CoreOrigin {
    let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    };
    if !configured.trim().is_empty() {
        CoreOrigin::Custom
    } else if same(core, &managed_core(data_dir)) {
        CoreOrigin::Downloaded
    } else if bundled_core().is_some_and(|b| same(core, &b)) {
        CoreOrigin::Bundled
    } else {
        CoreOrigin::System
    }
}

/// Where a core update goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreTarget {
    /// A folder sboxrust can write to.
    Dir(PathBuf),
    /// A folder only root can write (a `.deb` install): updated through `pkexec`.
    Privileged(PathBuf),
}

fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".sboxrust-write-test-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Updates replace the core in use, in its own folder. `None` for a custom core path (the user manages it).
/// The data folder is used when there is no core yet, for a core found on PATH (a system package is not
/// touched), and on macOS (changing files inside the signed app bundle would break it).
pub fn core_update_target(
    core: Option<&Path>,
    configured: &str,
    data_dir: &Path,
) -> Option<CoreTarget> {
    let managed_dir = managed_core(data_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let Some(core) = core else {
        return Some(CoreTarget::Dir(managed_dir));
    };
    match core_origin(core, configured, data_dir) {
        CoreOrigin::Custom => None,
        CoreOrigin::Downloaded | CoreOrigin::System => Some(CoreTarget::Dir(managed_dir)),
        CoreOrigin::Bundled if cfg!(target_os = "macos") => Some(CoreTarget::Dir(managed_dir)),
        CoreOrigin::Bundled => {
            let dir = core.parent().map(Path::to_path_buf).unwrap_or_default();
            if writable(&dir) {
                Some(CoreTarget::Dir(dir))
            } else if cfg!(target_os = "linux") {
                Some(CoreTarget::Privileged(dir))
            } else {
                Some(CoreTarget::Dir(managed_dir))
            }
        }
    }
}
