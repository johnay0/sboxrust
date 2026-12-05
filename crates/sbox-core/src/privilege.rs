//! TUN mode needs privileges. sboxrust itself keeps running as the user; only the core gets them:
//!
//! - Linux: `pkexec setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep <core>` (asks for the password once,
//!   repeated after a core update).
//! - macOS: the core becomes setuid root through an administrator prompt (`osascript … with administrator privileges`).
//! - Windows: the whole app must run elevated; [`relaunch_elevated`] restarts it through UAC.

use std::path::Path;

use anyhow::Result;

/// Whether the core can create a TUN device as things stand.
pub fn core_has_privileges(core: &Path) -> bool {
    imp::core_has_privileges(core)
}

/// Grants the core the privileges TUN needs, prompting the user through the system's own dialog.
pub fn grant(core: &Path) -> Result<()> {
    imp::grant(core)
}

/// Grants TUN privileges to the core sboxrust uses and returns the file that got them. On macOS a core that isn't
/// a custom path (the one inside the app bundle, which must stay intact) is copied to `managed` (the data
/// folder's core, which is found first) and the copy is made setuid. Everywhere else, and for a custom core path
/// (the only core sboxrust runs then), the core itself gets them.
pub fn grant_core(core: &Path, managed: &Path, custom_path: bool) -> Result<std::path::PathBuf> {
    if cfg!(target_os = "macos") && !custom_path && core != managed {
        if let Some(dir) = managed.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::copy(core, managed)?;
        grant(managed)?;
        return Ok(managed.to_path_buf());
    }
    grant(core)?;
    Ok(core.to_path_buf())
}

/// Explains what [`grant`] will do, for the confirmation dialog.
pub fn grant_description() -> &'static str {
    imp::DESCRIPTION
}

/// Windows: restarts this executable elevated (UAC). Returns Ok when the elevated copy was launched.
pub fn relaunch_elevated(args: &[String]) -> Result<()> {
    imp::relaunch_elevated(args)
}

pub fn is_elevated() -> bool {
    imp::is_elevated()
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::Path;
    use std::process::Command;

    use anyhow::{Result, bail};

    pub const DESCRIPTION: &str = "sboxrust will run `pkexec setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep` on the sing-box binary. You will be asked for your password.";

    pub fn is_elevated() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// Reads the file capability xattr and checks CAP_NET_ADMIN (bit 12) in the permitted set.
    pub fn core_has_privileges(core: &Path) -> bool {
        if is_elevated() {
            return true;
        }
        use std::os::unix::ffi::OsStrExt;
        let Ok(path) = std::ffi::CString::new(core.as_os_str().as_bytes()) else {
            return false;
        };
        let name = c"security.capability";
        let mut buf = [0u8; 64];
        // SAFETY: valid C strings and a buffer of the given length.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 8 {
            return false;
        }
        let permitted = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        permitted & (1 << 12) != 0
    }

    pub fn grant(core: &Path) -> Result<()> {
        let setcap = ["/usr/sbin/setcap", "/sbin/setcap", "/usr/bin/setcap"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or("setcap");
        let status = Command::new("pkexec")
            .arg(setcap)
            .arg("cap_net_admin,cap_net_raw,cap_net_bind_service+ep")
            .arg(core)
            .status()
            .map_err(|e| anyhow::anyhow!("pkexec: {e} (install polkit, or run: sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep {})", core.display()))?;
        if !status.success() {
            bail!(
                "granting privileges failed or was cancelled. Manually: sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep {}",
                core.display()
            );
        }
        Ok(())
    }

    pub fn relaunch_elevated(_args: &[String]) -> Result<()> {
        bail!("not needed on Linux")
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;

    use anyhow::{Result, bail};

    pub const DESCRIPTION: &str = "sboxrust will make the sing-box binary owned by root with the setuid bit, so it can create the TUN interface. macOS will ask for an administrator password.";

    pub fn is_elevated() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    pub fn core_has_privileges(core: &Path) -> bool {
        if is_elevated() {
            return true;
        }
        std::fs::metadata(core).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0)
    }

    pub fn grant(core: &Path) -> Result<()> {
        // The path goes in as an argument and AppleScript's `quoted form of` quotes it for the shell, so nothing
        // in it needs escaping here.
        let out = Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "set p to quoted form of (item 1 of argv)",
                "-e",
                "do shell script \"chown root:wheel \" & p & \" && chmod 4755 \" & p with administrator privileges with prompt \"sboxrust needs to allow sing-box to create the TUN interface.\"",
                "-e",
                "end run",
            ])
            .arg(core)
            .output()?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    pub fn relaunch_elevated(_args: &[String]) -> Result<()> {
        bail!("not needed on macOS")
    }
}

#[cfg(windows)]
mod imp {
    use std::path::Path;

    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    pub const DESCRIPTION: &str = "TUN mode on Windows needs administrator rights. sboxrust will restart itself as administrator (UAC prompt).";

    pub fn is_elevated() -> bool {
        // SAFETY: standard token query on our own process; handles are closed.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub fn core_has_privileges(_core: &Path) -> bool {
        is_elevated()
    }

    pub fn grant(_core: &Path) -> Result<()> {
        bail!("restart sboxrust as administrator to use TUN mode")
    }

    pub fn relaunch_elevated(args: &[String]) -> Result<()> {
        let exe = std::env::current_exe()?;
        let wide = |s: &str| {
            s.encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>()
        };
        let verb = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let params = wide(
            &args
                .iter()
                .map(|a| super::windows_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        );
        // SAFETY: NUL-terminated wide strings that outlive the call.
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (r as isize) <= 32 {
            bail!("elevation was cancelled or failed");
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use std::path::Path;

    use anyhow::{Result, bail};

    pub const DESCRIPTION: &str = "Run sboxrust as root to use TUN mode.";

    pub fn is_elevated() -> bool {
        false
    }
    pub fn core_has_privileges(_core: &Path) -> bool {
        false
    }
    pub fn grant(_core: &Path) -> Result<()> {
        bail!("not supported on this platform")
    }
    pub fn relaunch_elevated(_args: &[String]) -> Result<()> {
        bail!("not supported on this platform")
    }
}

/// Quotes one argument for a Windows command line (the rules `CommandLineToArgvW` undoes): backslashes are only
/// special before a quote, so they are doubled there and before the closing quote.
#[cfg(any(windows, test))]
fn windows_quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '\n', '\x0b', '"']) {
        return a.to_owned();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::windows_quote;

    #[test]
    fn windows_arguments() {
        assert_eq!(windows_quote("--connect"), "--connect");
        assert_eq!(windows_quote(r"D:\x\"), r"D:\x\");
        assert_eq!(windows_quote(r"D:\my data\"), r#""D:\my data\\""#);
        assert_eq!(windows_quote(r#"a"b"#), r#""a\"b""#);
        assert_eq!(windows_quote(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(windows_quote(""), r#""""#);
    }
}
