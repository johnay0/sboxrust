//! Where sboxrust keeps its data and looks for the sing-box core.

use std::path::{Path, PathBuf};

pub const CORE_NAME: &str = if cfg!(windows) {
    "sing-box.exe"
} else {
    "sing-box"
};

/// The data directory: `--data-dir`/`SBOXRUST_DATA_DIR`, a `data` folder next to the executable when a
/// `portable` marker file is there, else the platform's config directory.
pub fn data_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(d) = override_dir {
        return d.to_path_buf();
    }
    if let Some(d) = std::env::var_os("SBOXRUST_DATA_DIR") {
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
