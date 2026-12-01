//! Updating sboxrust itself from its GitHub releases.
//!
//! How the new version is installed depends on how this copy was installed:
//! - **Archive** (Linux `.tar.gz`, Windows `.zip`, portable): the files next to the executable are replaced.
//!   Running executables are renamed to `*.old` first (Windows can rename, not overwrite, a running `.exe`);
//!   [`cleanup`] removes them on the next start.
//! - **Debian package** (`/usr/lib/sboxrust`): the release's `.deb` is installed with `pkexec dpkg -i`.
//! - **macOS app bundle**: the `.dmg` is mounted and `sboxrust.app` is swapped for the new one.
//!
//! Every download is checked against the release's `SHA256SUMS.txt` before anything is replaced.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::download::{compare_versions, get_bytes, platform};

/// `owner/name` of the GitHub repository, from Cargo's `repository` field.
pub fn repo() -> &'static str {
    env!("CARGO_PKG_REPOSITORY").trim_start_matches("https://github.com/")
}

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub enum InstallKind {
    /// Files in a writable folder: the executable's directory.
    Archive(PathBuf),
    /// Installed from the `.deb` (`/usr/lib/sboxrust`).
    Deb,
    /// A macOS `.app` bundle (path of the bundle).
    MacBundle(PathBuf),
}

pub fn install_kind() -> Result<InstallKind> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let dir = exe
        .parent()
        .context("executable has no folder")?
        .to_path_buf();
    if cfg!(target_os = "macos")
        && let Some(bundle) = dir
            .parent()
            .and_then(Path::parent)
            .filter(|b| b.extension().is_some_and(|e| e == "app"))
    {
        return Ok(InstallKind::MacBundle(bundle.to_path_buf()));
    }
    if cfg!(target_os = "linux") && dir == Path::new("/usr/lib/sboxrust") {
        return Ok(InstallKind::Deb);
    }
    Ok(InstallKind::Archive(dir))
}

#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    pub url: String,
    asset_url: String,
    asset_name: String,
    sums_url: Option<String>,
}

fn asset_name(version: &str, kind: &InstallKind) -> Result<String> {
    let plat = platform()?;
    Ok(match kind {
        InstallKind::Deb => format!(
            "sboxrust_{version}_{}.deb",
            plat.trim_start_matches("linux-")
        ),
        InstallKind::MacBundle(_) => format!("sboxrust-{version}-{plat}.dmg"),
        InstallKind::Archive(_) if plat.starts_with("windows") => {
            format!("sboxrust-{version}-{plat}.zip")
        }
        InstallKind::Archive(_) if plat.starts_with("darwin") => {
            format!("sboxrust-{version}-{plat}.dmg")
        }
        InstallKind::Archive(_) => format!("sboxrust-{version}-{plat}.tar.gz"),
    })
}

/// The latest release, if it is newer than this build and has a package for this platform.
pub fn check(proxy: Option<&str>) -> Result<Option<Release>> {
    let body = get_bytes(
        &format!("https://api.github.com/repos/{}/releases/latest", repo()),
        proxy,
        30,
    )?;
    let v: serde_json::Value = serde_json::from_slice(&body)?;
    let tag = v["tag_name"]
        .as_str()
        .ok_or_else(|| anyhow!("no tag_name in GitHub's answer"))?;
    let version = tag.trim_start_matches('v').to_owned();
    if compare_versions(&version, CURRENT) != std::cmp::Ordering::Greater {
        return Ok(None);
    }
    let kind = install_kind()?;
    let want = asset_name(&version, &kind)?;
    let assets = v["assets"].as_array().cloned().unwrap_or_default();
    let find = |name: &str| {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .and_then(|a| a["browser_download_url"].as_str())
            .map(str::to_owned)
    };
    let asset_url = find(&want).ok_or_else(|| anyhow!("release {tag} has no {want}"))?;
    Ok(Some(Release {
        url: v["html_url"].as_str().unwrap_or_default().to_owned(),
        sums_url: find("SHA256SUMS.txt"),
        asset_url,
        asset_name: want,
        version,
    }))
}

/// How to start the new version once it is installed.
#[derive(Debug, Clone)]
pub enum Relaunch {
    Exe(PathBuf),
    MacBundle(PathBuf),
}

impl Relaunch {
    pub fn spawn(&self, args: &[&str]) -> Result<()> {
        match self {
            Relaunch::Exe(p) => {
                Command::new(p).args(args).spawn()?;
            }
            Relaunch::MacBundle(b) => {
                Command::new("open")
                    .arg("-n")
                    .arg(b)
                    .arg("--args")
                    .args(args)
                    .spawn()?;
            }
        }
        Ok(())
    }
}

/// Downloads and verifies the release package (safe to do while connected).
pub fn download(release: &Release, proxy: Option<&str>) -> Result<Vec<u8>> {
    let bytes = get_bytes(&release.asset_url, proxy, 900)?;
    let sums_url = release.sums_url.as_deref().ok_or_else(|| {
        anyhow!("the release has no SHA256SUMS.txt; refusing to install an unverified update")
    })?;
    let sums = String::from_utf8(get_bytes(sums_url, proxy, 60)?)?;
    let expected = sums
        .lines()
        .find_map(|l| {
            let (hash, name) = l.split_once(char::is_whitespace)?;
            (name.trim().trim_start_matches('*') == release.asset_name).then(|| hash.to_lowercase())
        })
        .ok_or_else(|| anyhow!("{} is not listed in SHA256SUMS.txt", release.asset_name))?;
    let actual = hex(&Sha256::digest(&bytes));
    if actual != expected {
        bail!(
            "checksum mismatch for {} (got {actual}, expected {expected})",
            release.asset_name
        );
    }
    Ok(bytes)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Installs a downloaded, verified package. Stop the core first: its files may be replaced.
pub fn install(release: &Release, bytes: &[u8]) -> Result<Relaunch> {
    match install_kind()? {
        InstallKind::Archive(dir) => install_archive(&dir, &release.asset_name, bytes),
        InstallKind::Deb => install_deb(&release.asset_name, bytes),
        InstallKind::MacBundle(bundle) => install_bundle(&bundle, bytes),
    }
}

fn install_archive(dir: &Path, name: &str, bytes: &[u8]) -> Result<Relaunch> {
    let stage = dir.join(".sboxrust-update");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).with_context(|| {
        format!(
            "{} is not writable; download the update from the release page instead",
            dir.display()
        )
    })?;
    let cursor = std::io::Cursor::new(bytes);
    if name.ends_with(".zip") {
        zip::ZipArchive::new(cursor)?.extract(&stage)?;
    } else {
        tar::Archive::new(flate2::read::GzDecoder::new(cursor)).unpack(&stage)?;
    }
    // The archive holds one top-level folder.
    let top = std::fs::read_dir(&stage)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .ok_or_else(|| anyhow!("unexpected archive layout"))?;
    for entry in std::fs::read_dir(&top)? {
        let src = entry?.path();
        if !src.is_file() {
            continue;
        }
        let file = src.file_name().context("file name")?;
        let dst = dir.join(file);
        if dst.exists() {
            // Renaming works even for a running executable or loaded library on Windows.
            let old = dir.join(format!("{}.old", file.to_string_lossy()));
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&dst, &old)
                .with_context(|| format!("moving {} aside", dst.display()))?;
        }
        std::fs::rename(&src, &dst).with_context(|| format!("installing {}", dst.display()))?;
    }
    let _ = std::fs::remove_dir_all(&stage);
    Ok(Relaunch::Exe(dir.join(if cfg!(windows) {
        "sboxrust.exe"
    } else {
        "sboxrust"
    })))
}

fn install_deb(name: &str, bytes: &[u8]) -> Result<Relaunch> {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, bytes)?;
    let status = Command::new("pkexec")
        .args(["dpkg", "-i"])
        .arg(&path)
        .status()
        .map_err(|e| {
            anyhow!(
                "pkexec: {e} (install manually: sudo apt install {})",
                path.display()
            )
        })?;
    let _ = std::fs::remove_file(&path);
    if !status.success() {
        bail!("installing the package failed or was cancelled");
    }
    Ok(Relaunch::Exe(PathBuf::from("/usr/lib/sboxrust/sboxrust")))
}

fn install_bundle(bundle: &Path, bytes: &[u8]) -> Result<Relaunch> {
    let parent = bundle.parent().context("bundle folder")?;
    let tmp = std::env::temp_dir().join(format!("sboxrust-update-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let dmg = tmp.join("update.dmg");
    std::fs::write(&dmg, bytes)?;
    let mnt = tmp.join("mnt");
    let out = Command::new("hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
        .arg(&mnt)
        .arg(&dmg)
        .output()?;
    if !out.status.success() {
        bail!(
            "mounting the update failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let staged = parent.join(".sboxrust.app.new");
    let old = parent.join(".sboxrust.app.old");
    let _ = std::fs::remove_dir_all(&staged);
    let copy = Command::new("ditto")
        .arg(mnt.join("sboxrust.app"))
        .arg(&staged)
        .status();
    let _ = Command::new("hdiutil")
        .arg("detach")
        .arg(&mnt)
        .arg("-quiet")
        .status();
    let _ = std::fs::remove_dir_all(&tmp);
    if !copy.is_ok_and(|s| s.success()) {
        let _ = std::fs::remove_dir_all(&staged);
        bail!(
            "{} is not writable; download the update from the release page instead",
            parent.display()
        );
    }
    let _ = std::fs::remove_dir_all(&old);
    std::fs::rename(bundle, &old)?;
    if let Err(e) = std::fs::rename(&staged, bundle) {
        let _ = std::fs::rename(&old, bundle);
        return Err(e.into());
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(Relaunch::MacBundle(bundle.to_path_buf()))
}

/// Removes leftovers of a previous update (`*.old` files next to the executable).
pub fn cleanup() {
    let Ok(InstallKind::Archive(dir)) = install_kind() else {
        return;
    };
    let _ = std::fs::remove_dir_all(dir.join(".sboxrust-update"));
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "old") {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names_match_the_release_workflow() {
        let plat = platform().unwrap();
        let dir = InstallKind::Archive(PathBuf::from("/x"));
        let name = asset_name("1.2.3", &dir).unwrap();
        if plat.starts_with("linux") {
            assert_eq!(name, format!("sboxrust-1.2.3-{plat}.tar.gz"));
            let arch = plat.trim_start_matches("linux-");
            assert_eq!(
                asset_name("1.2.3", &InstallKind::Deb).unwrap(),
                format!("sboxrust_1.2.3_{arch}.deb")
            );
        }
        assert!(repo().contains('/') && !repo().contains("github.com"));
    }
}
