use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, general_purpose};

const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const STD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, LENIENT);
const URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, LENIENT);

/// Decodes standard or URL-safe base64, padded or not, ignoring whitespace.
pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    STD.decode(&clean)
        .or_else(|_| URL.decode(&clean))
        .map_err(|e| anyhow!("base64: {e}"))
}

pub fn b64_encode(b: impl AsRef<[u8]>) -> String {
    general_purpose::STANDARD.encode(b)
}

/// sing-box types configured under `endpoints` rather than `outbounds`.
pub fn is_endpoint_type(ty: &str) -> bool {
    matches!(
        ty,
        "wireguard" | "tailscale" | "openvpn-client" | "openconnect"
    )
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// A free TCP port on localhost.
pub fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(l.local_addr()?.port())
}

pub fn random_secret() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Writes via a temporary file and rename, so readers never see a half-written file. The data is flushed to disk
/// before the rename, so a crash or power loss leaves either the old or the new file, never an empty one.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    // Unique per call, so threads writing the same file at once don't share a temporary file.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!(
        "tmp{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()
    })();
    if let Err(e) = written.and_then(|_| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Creates a new, empty folder only this user can open (mode 0700 on Unix) under the system's temporary folder.
/// Its name is random and it must not exist yet, so another local user can't prepare it in advance.
pub fn private_temp_dir(prefix: &str) -> Result<std::path::PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..8 {
        let dir = base.join(format!("{prefix}-{}", random_secret()));
        #[allow(unused_mut)] // only changed on Unix
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        match b.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow!(
                    "creating a temporary folder in {}: {e}",
                    base.display()
                ));
            }
        }
    }
    Err(anyhow!(
        "could not create a temporary folder in {}",
        base.display()
    ))
}

/// An absolute version of `p` (relative to the current folder), without resolving links.
pub fn absolute(p: &std::path::Path) -> std::path::PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}
