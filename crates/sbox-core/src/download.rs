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
        // An unreachable server fails fast instead of using up the whole timeout.
        .timeout_connect(Some(Duration::from_secs(20)))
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
    latest_release_tag("SagerNet/sing-box", proxy).map(|t| t.trim_start_matches('v').to_owned())
}

/// The tag of a GitHub repository's latest release. Asks the API first, then falls back to the
/// `releases/latest` web redirect, which isn't rate-limited: the API allows 60 requests an hour per address,
/// and a proxy's exit address is shared by many users.
pub fn latest_release_tag(repo: &str, proxy: Option<&str>) -> Result<String> {
    let api = (|| -> Result<String> {
        let body = get_bytes(
            &format!("https://api.github.com/repos/{repo}/releases/latest"),
            proxy,
            30,
        )?;
        let v: serde_json::Value = serde_json::from_slice(&body)?;
        v["tag_name"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("no tag_name in GitHub's answer"))
    })();
    api.or_else(|e| latest_tag_from_redirect(repo, proxy).map_err(|_| e))
}

/// `https://github.com/<repo>/releases/latest` redirects to `…/releases/tag/<tag>`.
pub fn latest_tag_from_redirect(repo: &str, proxy: Option<&str>) -> Result<String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(concat!("sboxrust/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = proxy {
        cfg = cfg.proxy(Some(ureq::Proxy::new(p)?));
    }
    let agent: ureq::Agent = cfg.build().into();
    let url = format!("https://github.com/{repo}/releases/latest");
    let r = agent
        .get(&url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    let location = r
        .headers()
        .get("location")
        .and_then(|l| l.to_str().ok())
        .ok_or_else(|| anyhow!("GET {url}: HTTP {} without a redirect", r.status()))?;
    location
        .rsplit_once("/releases/tag/")
        .map(|(_, t)| t.trim_end_matches('/').to_owned())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("GET {url}: unexpected redirect to {location}"))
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
    // Only the file name is used (split on both separators: a zip entry may use `\\`), so no entry can write
    // outside `dest_dir`.
    let wanted = |n: &str| -> Option<String> {
        let base = n.rsplit(['/', '\\']).next()?.to_owned();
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

/// Installs into a folder only root can write (a `.deb` install's `/usr/lib/sboxrust`): the core is unpacked
/// into a temporary folder, then copied over with `pkexec install`.
pub fn install_core_privileged(
    version: &str,
    dest_dir: &Path,
    proxy: Option<&str>,
) -> Result<PathBuf> {
    // A fresh folder only this user can open: what `pkexec install` copies as root can't be swapped meanwhile.
    let tmp = crate::util::private_temp_dir("sboxrust-core")?;
    if let Err(e) = install_core(version, &tmp, proxy) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    let files: Vec<PathBuf> = std::fs::read_dir(&tmp)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    let status = std::process::Command::new("pkexec")
        .args(["install", "-m", "0755", "-t"])
        .arg(dest_dir)
        .args(&files)
        .status()
        .map_err(|e| anyhow!("pkexec: {e}"));
    let _ = std::fs::remove_dir_all(&tmp);
    if !status?.success() {
        bail!(
            "installing into {} failed or was cancelled",
            dest_dir.display()
        );
    }
    Ok(dest_dir.join(crate::paths::CORE_NAME))
}

/// Compares sing-box versions such as `1.14.6`, `v1.15.0-alpha.15`, `1.13.0-rc.1`. A pre-release sorts
/// before its release; pre-release tags compare by their numbers (`alpha.9 < alpha.10 < beta.1 < rc.1`).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn parse(v: &str) -> (Vec<u64>, Option<(u8, Vec<u64>)>) {
        let v = v.trim().trim_start_matches('v');
        let (main, pre) = match v.split_once('-') {
            Some((m, p)) => (m, Some(p)),
            None => (v, None),
        };
        let nums = |s: &str| -> Vec<u64> {
            s.split(|c: char| !c.is_ascii_digit())
                .filter(|p| !p.is_empty())
                .filter_map(|p| p.parse().ok())
                .collect()
        };
        let pre = pre.map(|p| {
            let rank = if p.starts_with("alpha") {
                0
            } else if p.starts_with("beta") {
                1
            } else if p.starts_with("rc") {
                2
            } else {
                3
            };
            (rank, nums(p))
        });
        (nums(main), pre)
    }
    let (am, ap) = parse(a);
    let (bm, bp) = parse(b);
    am.cmp(&bm).then_with(|| match (ap, bp) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    })
}

#[cfg(test)]
mod tests {
    use super::compare_versions;
    use std::cmp::Ordering::*;

    #[test]
    fn versions() {
        assert_eq!(compare_versions("1.14.6", "1.14.6"), Equal);
        assert_eq!(compare_versions("1.14.6", "v1.14.7"), Less);
        assert_eq!(compare_versions("1.14.10", "1.14.9"), Greater);
        assert_eq!(compare_versions("1.15.0-alpha.15", "1.14.6"), Greater);
        assert_eq!(compare_versions("1.15.0-alpha.15", "1.15.0"), Less);
        assert_eq!(compare_versions("1.15.0-alpha.9", "1.15.0-alpha.10"), Less);
        assert_eq!(compare_versions("1.15.0-rc.1", "1.15.0-beta.3"), Greater);
    }
}
