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

/// The latest release, if it is newer than this build and has a package for this platform. Uses GitHub's API, or
/// when that fails (it is rate-limited per address) the `releases/latest` redirect and the usual download URLs.
pub fn check(proxy: Option<&str>) -> Result<Option<Release>> {
    let api = get_bytes(
        &format!("https://api.github.com/repos/{}/releases/latest", repo()),
        proxy,
        30,
    )
    .and_then(|b| Ok(serde_json::from_slice::<serde_json::Value>(&b)?))
    .and_then(|v| {
        let tag = v["tag_name"]
            .as_str()
            .ok_or_else(|| anyhow!("no tag_name in GitHub's answer"))?
            .to_owned();
        Ok((tag, v))
    });
    let (tag, release) = match api {
        Ok((tag, v)) => (tag, Some(v)),
        Err(e) => (
            crate::download::latest_tag_from_redirect(repo(), proxy).map_err(|_| e)?,
            None,
        ),
    };
    let version = tag.trim_start_matches('v').to_owned();
    if compare_versions(&version, CURRENT) != std::cmp::Ordering::Greater {
        return Ok(None);
    }
    let kind = install_kind()?;
    let want = asset_name(&version, &kind)?;
    let download_url = |name: &str| {
        format!(
            "https://github.com/{}/releases/download/{tag}/{name}",
            repo()
        )
    };
    let (asset_url, sums_url, url) = match &release {
        Some(v) => {
            let assets = v["assets"].as_array().cloned().unwrap_or_default();
            let find = |name: &str| {
                assets
                    .iter()
                    .find(|a| a["name"].as_str() == Some(name))
                    .and_then(|a| a["browser_download_url"].as_str())
                    .map(str::to_owned)
            };
            (
                find(&want).ok_or_else(|| anyhow!("release {tag} has no {want}"))?,
                find("SHA256SUMS.txt"),
                v["html_url"].as_str().unwrap_or_default().to_owned(),
            )
        }
        None => (
            download_url(&want),
            Some(download_url("SHA256SUMS.txt")),
            format!("https://github.com/{}/releases/tag/{tag}", repo()),
        ),
    };
    Ok(Some(Release {
        url,
        sums_url,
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
    let r = stage_and_swap(dir, &stage, name, bytes);
    let _ = std::fs::remove_dir_all(&stage);
    r?;
    Ok(Relaunch::Exe(dir.join(if cfg!(windows) {
        "sboxrust.exe"
    } else {
        "sboxrust"
    })))
}

/// Unpacks the package into `stage`, then moves its files into `dir`, each existing file renamed to `*.old` first
/// (Windows can rename, not overwrite, a running executable). If any step fails, the files already moved are put
/// back, so a failed update leaves the old version working.
fn stage_and_swap(dir: &Path, stage: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let cursor = std::io::Cursor::new(bytes);
    if name.ends_with(".zip") {
        zip::ZipArchive::new(cursor)?.extract(stage)?;
    } else {
        tar::Archive::new(flate2::read::GzDecoder::new(cursor)).unpack(stage)?;
    }
    // The archive holds one top-level folder.
    let top = std::fs::read_dir(stage)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .ok_or_else(|| anyhow!("unexpected archive layout"))?;
    let keep_core = keep_installed_core(dir, &top);
    let mut moved: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let result = (|| -> Result<()> {
        for entry in std::fs::read_dir(&top)? {
            let src = entry?.path();
            if !src.is_file() {
                continue;
            }
            let file = src.file_name().context("file name")?.to_owned();
            if keep_core && is_core_file(&file.to_string_lossy()) {
                continue;
            }
            let dst = dir.join(&file);
            let old = if dst.exists() {
                let old = dir.join(format!("{}.old", file.to_string_lossy()));
                let _ = std::fs::remove_file(&old);
                rename_retrying(&dst, &old)
                    .with_context(|| format!("moving {} aside", dst.display()))?;
                Some(old)
            } else {
                None
            };
            if let Err(e) = rename_retrying(&src, &dst) {
                if let Some(old) = &old {
                    let _ = std::fs::rename(old, &dst);
                }
                return Err(anyhow::Error::from(e).context(format!("installing {}", dst.display())));
            }
            moved.push((dst, old));
        }
        Ok(())
    })();
    if result.is_err() {
        for (dst, old) in moved.iter().rev() {
            let _ = std::fs::remove_file(dst);
            if let Some(old) = old {
                let _ = std::fs::rename(old, dst);
            }
        }
    }
    result
}

/// The sing-box binary and the `libcronet` library that goes with it.
fn is_core_file(name: &str) -> bool {
    name == crate::paths::CORE_NAME || name.starts_with("libcronet")
}

/// Whether the core already next to sboxrust stays: it was updated in place to a version at least as new as the
/// package's (replacing it would downgrade it, and on Linux drop the TUN capabilities granted to it).
fn keep_installed_core(dir: &Path, staged: &Path) -> bool {
    let installed = dir.join(crate::paths::CORE_NAME);
    let new = staged.join(crate::paths::CORE_NAME);
    if !installed.is_file() || !new.is_file() {
        return false;
    }
    match (
        crate::process::version(&installed),
        crate::process::version(&new),
    ) {
        (Ok(a), Ok(b)) => compare_versions(&a, &b) != std::cmp::Ordering::Less,
        _ => false,
    }
}

/// `rename`, retried for a few seconds on Windows, where an antivirus scanning a fresh file briefly locks it.
fn rename_retrying(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = if cfg!(windows) { 10 } else { 1 };
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if tries <= 1 => return Err(e),
            Err(_) => {
                tries -= 1;
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
    }
}

/// Run as root through pkexec with the package as `$1`. Installs it, then keeps the core from being downgraded
/// or losing its TUN capabilities: a core that was updated in place to a newer version than the package's is put
/// back (with its capabilities), and when the old core had capabilities (`$2` = 1) the new one gets them again.
const DEB_SCRIPT: &str = r#"set -e
dir=/usr/lib/sboxrust
keep="$dir/.core-keep"
rm -rf "$keep"
old=""
if [ -x "$dir/sing-box" ]; then
  mkdir -p "$keep"
  for f in "$dir/sing-box" "$dir"/libcronet*; do
    if [ -f "$f" ]; then cp -a "$f" "$keep/"; fi
  done
  old=$("$dir/sing-box" version 2>/dev/null | sed -n '1s/^sing-box version //p')
fi
dpkg -i "$1"
if [ -n "$old" ]; then
  new=$("$dir/sing-box" version 2>/dev/null | sed -n '1s/^sing-box version //p')
  if [ -n "$new" ] && dpkg --compare-versions "$(echo "$old" | tr - '~')" gt "$(echo "$new" | tr - '~')"; then
    cp -a "$keep"/. "$dir/"
  elif [ "$2" = 1 ]; then
    setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep "$dir/sing-box" || true
  fi
fi
rm -rf "$keep"
"#;

fn install_deb(name: &str, bytes: &[u8]) -> Result<Relaunch> {
    // A fresh folder only this user can open, so the package can't be swapped before root installs it.
    let tmp = crate::util::private_temp_dir("sboxrust-update")?;
    let path = tmp.join(name);
    let r = (|| -> Result<()> {
        std::fs::write(&path, bytes)?;
        let core = Path::new("/usr/lib/sboxrust").join(crate::paths::CORE_NAME);
        let had_caps =
            !crate::privilege::is_elevated() && crate::privilege::core_has_privileges(&core);
        let status = Command::new("pkexec")
            .args(["/bin/sh", "-c", DEB_SCRIPT, "sh"])
            .arg(&path)
            .arg(if had_caps { "1" } else { "0" })
            .status()
            .map_err(|e| {
                anyhow!(
                    "pkexec: {e} (download the .deb from the release page and run: sudo apt install ./{name})"
                )
            })?;
        if !status.success() {
            bail!("installing the package failed or was cancelled");
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    r?;
    Ok(Relaunch::Exe(PathBuf::from("/usr/lib/sboxrust/sboxrust")))
}

fn install_bundle(bundle: &Path, bytes: &[u8]) -> Result<Relaunch> {
    let parent = bundle.parent().context("bundle folder")?;
    let tmp = crate::util::private_temp_dir("sboxrust-update")?;
    let r = swap_bundle(bundle, parent, &tmp, bytes);
    let _ = std::fs::remove_dir_all(&tmp);
    r?;
    Ok(Relaunch::MacBundle(bundle.to_path_buf()))
}

fn swap_bundle(bundle: &Path, parent: &Path, tmp: &Path, bytes: &[u8]) -> Result<()> {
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
    Ok(())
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

    /// A tar.gz release with one top folder holding a fake core of `version` and a fake app binary.
    #[cfg(unix)]
    fn package(version: &str) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut add = |name: &str, body: String| {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, format!("sboxrust-x/{name}"), body.as_bytes())
                .unwrap();
        };
        add(
            crate::paths::CORE_NAME,
            format!("#!/bin/sh\necho 'sing-box version {version}'\n"),
        );
        add("sboxrust", "new app".into());
        b.into_inner().unwrap().finish().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn archive_update_keeps_a_newer_core() {
        use std::os::unix::fs::PermissionsExt;
        for (installed, packaged, kept) in [("1.15.0", "1.14.6", true), ("1.13.0", "1.14.6", false)]
        {
            let dir = crate::util::private_temp_dir("sbox-selfupdate-test").unwrap();
            let core = dir.join(crate::paths::CORE_NAME);
            std::fs::write(
                &core,
                format!("#!/bin/sh\necho 'sing-box version {installed}'\n"),
            )
            .unwrap();
            std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(dir.join("sboxrust"), "old app").unwrap();
            install_archive(&dir, "x.tar.gz", &package(packaged)).unwrap();
            assert_eq!(
                std::fs::read_to_string(dir.join("sboxrust")).unwrap(),
                "new app"
            );
            let want = if kept { installed } else { packaged };
            assert_eq!(crate::process::version(&core).unwrap(), want);
            assert!(!dir.join(".sboxrust-update").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
