//! Downloads: rule sets and the sing-box core itself (from SagerNet/sing-box GitHub releases).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::config::RuleSetRef;
use crate::util::write_atomic;

fn agent(proxy: Option<&str>, timeout: u64) -> Result<ureq::Agent> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout)))
        .user_agent(concat!("sboxrust/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = proxy {
        cfg = cfg.proxy(Some(ureq::Proxy::new(p)?));
    }
    Ok(cfg.build().into())
}

pub fn get_bytes(url: &str, proxy: Option<&str>, timeout: u64) -> Result<Vec<u8>> {
    let mut r = agent(proxy, timeout)?
        .get(url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    r.body_mut()
        .with_config()
        .limit(300 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| anyhow!("reading {url}: {e}"))
}

pub fn rule_set_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("rules")
}

pub fn rule_set_path(data_dir: &Path, r: &RuleSetRef) -> PathBuf {
    rule_set_dir(data_dir).join(r.file_name())
}

/// Downloads the rule sets; returns the errors of the ones that failed.
pub fn download_rule_sets(
    data_dir: &Path,
    sets: &[RuleSetRef],
    template: &str,
    proxy: Option<&str>,
) -> Vec<String> {
    let mut errors = Vec::new();
    for r in sets {
        let url = r.url(template);
        match get_bytes(&url, proxy, 60) {
            Ok(b) if b.len() > 4 && &b[..3] == b"SRS" => {
                if let Err(e) = write_atomic(&rule_set_path(data_dir, r), &b) {
                    errors.push(format!("{}: {e}", r.0));
                }
            }
            Ok(_) => errors.push(format!("{}: not a rule set (check the name)", r.0)),
            Err(e) => errors.push(format!("{}: {e:#}", r.0)),
        }
    }
    errors
}

/// The release asset suffix for this platform, e.g. `linux-amd64`.
pub fn platform() -> Result<String> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "windows",
        "android" => "android",
        o => bail!("no sing-box release for {o}"),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "armv7",
        "loongarch64" => "loong64",
        a => bail!("no sing-box release for {a}"),
    };
    Ok(format!("{os}-{arch}"))
}

pub fn latest_core_version(proxy: Option<&str>) -> Result<String> {
    let body = get_bytes(
        "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
        proxy,
        30,
    )?;
    let v: serde_json::Value = serde_json::from_slice(&body)?;
    v["tag_name"]
        .as_str()
        .map(|t| t.trim_start_matches('v').to_owned())
        .ok_or_else(|| anyhow!("no tag_name in GitHub's answer"))
}

/// Downloads sing-box `version` and installs it (binary plus `libcronet`, used by the naive outbound) into `dest_dir`.
pub fn install_core(version: &str, dest_dir: &Path, proxy: Option<&str>) -> Result<PathBuf> {
    let plat = platform()?;
    let ext = if plat.starts_with("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    let name = format!("sing-box-{version}-{plat}");
    let url =
        format!("https://github.com/SagerNet/sing-box/releases/download/v{version}/{name}.{ext}");
    let bytes = get_bytes(&url, proxy, 600)?;
    std::fs::create_dir_all(dest_dir)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let wanted = |n: &str| -> Option<String> {
        let base = n.rsplit('/').next()?.to_owned();
        (base == crate::paths::CORE_NAME || base.starts_with("libcronet")).then_some(base)
    };
    if ext == "zip" {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
        for i in 0..z.len() {
            let mut f = z.by_index(i)?;
            if let Some(base) = wanted(f.name()) {
                let mut b = Vec::new();
                f.read_to_end(&mut b)?;
                files.push((base, b));
            }
        }
    } else {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
        let mut t = tar::Archive::new(gz);
        for e in t.entries()? {
            let mut e = e?;
            let path = e.path()?.to_string_lossy().into_owned();
            if let Some(base) = wanted(&path) {
                let mut b = Vec::new();
                e.read_to_end(&mut b)?;
                files.push((base, b));
            }
        }
    }
    if !files.iter().any(|(n, _)| n == crate::paths::CORE_NAME) {
        bail!("{name}.{ext} has no {}", crate::paths::CORE_NAME);
    }
    for (n, b) in &files {
        let p = dest_dir.join(n);
        write_atomic(&p, b)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(dest_dir.join(crate::paths::CORE_NAME))
}
