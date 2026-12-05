//! Pointing the desktop's proxy settings at the mixed inbound.
//!
//! - Windows: WinINet registry values + `InternetSetOption` refresh.
//! - macOS: `networksetup` on every enabled network service.
//! - Linux: GNOME `gsettings`, and KDE's `kioslaverc` when running under KDE.

use anyhow::Result;

/// Hosts that bypass the proxy.
pub const BYPASS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "*.local",
];

pub fn set(host: &str, port: u16) -> Result<()> {
    imp::set(host, port)
}

pub fn clear() -> Result<()> {
    imp::clear()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| anyhow::anyhow!("{program}: {e}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{BYPASS, run};
    use anyhow::{Result, bail};

    fn has(program: &str) -> bool {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file()))
    }

    /// GNOME's proxy settings exist: gsettings is installed and has the schema (it often comes without it,
    /// e.g. on KDE desktops).
    fn gnome_available() -> bool {
        has("gsettings")
            && run("gsettings", &["writable", "org.gnome.system.proxy", "mode"]).is_ok()
    }

    fn kde_tool() -> Option<&'static str> {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        if !desktop.split(':').any(|d| d.eq_ignore_ascii_case("KDE")) {
            return None;
        }
        ["kwriteconfig6", "kwriteconfig5"]
            .into_iter()
            .find(|t| has(t))
    }

    fn kde(tool: &str, key: &str, value: &str) -> Result<()> {
        run(
            tool,
            &[
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
                value,
            ],
        )
        .map(|_| ())
    }

    fn kde_notify() {
        // No shell runs this: an empty string argument is `string:`, not `string:''`.
        let _ = run(
            "dbus-send",
            &[
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ],
        );
    }

    fn gnome_set(host: &str, port: u16) -> Result<()> {
        let port_s = port.to_string();
        for p in ["http", "https", "socks"] {
            let schema = format!("org.gnome.system.proxy.{p}");
            run("gsettings", &["set", &schema, "host", host])?;
            run("gsettings", &["set", &schema, "port", &port_s])?;
        }
        let ignore = format!(
            "[{}]",
            BYPASS
                .iter()
                .map(|h| format!("'{h}'"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy", "ignore-hosts", &ignore],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy", "mode", "manual"],
        )?;
        Ok(())
    }

    fn kde_set(tool: &str, host: &str, port: u16) -> Result<()> {
        let addr = format!("{host} {port}");
        kde(tool, "httpProxy", &format!("http://{addr}"))?;
        kde(tool, "httpsProxy", &format!("http://{addr}"))?;
        kde(tool, "socksProxy", &format!("socks://{addr}"))?;
        kde(tool, "NoProxyFor", &BYPASS.join(","))?;
        kde(tool, "ProxyType", "1")?;
        kde_notify();
        Ok(())
    }

    /// Sets GNOME's and (under KDE) KDE's proxy settings. Each is tried on its own, so a failing one (e.g.
    /// gsettings without GNOME's schemas on a KDE desktop) doesn't stop the other; an error only when none worked.
    pub fn set(host: &str, port: u16) -> Result<()> {
        let mut errors = Vec::new();
        let mut done = false;
        if gnome_available() {
            match gnome_set(host, port) {
                Ok(()) => done = true,
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        if let Some(t) = kde_tool() {
            match kde_set(t, host, port) {
                Ok(()) => done = true,
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        if done {
            return Ok(());
        }
        if errors.is_empty() {
            bail!(
                "no supported desktop proxy settings found (needs gsettings or KDE's kwriteconfig)"
            );
        }
        bail!("{}", errors.join("; "))
    }

    /// Turns both off (each attempted even if the other fails). Nothing to do, and Ok, on a desktop with neither.
    pub fn clear() -> Result<()> {
        let mut errors = Vec::new();
        if gnome_available()
            && let Err(e) = run(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", "none"],
            )
        {
            errors.push(format!("{e:#}"));
        }
        if let Some(t) = kde_tool() {
            match kde(t, "ProxyType", "0") {
                Ok(()) => kde_notify(),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("{}", errors.join("; "))
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{BYPASS, run};
    use anyhow::Result;

    const NS: &str = "/usr/sbin/networksetup";

    fn services() -> Result<Vec<String>> {
        Ok(run(NS, &["-listallnetworkservices"])?
            .lines()
            .skip(1)
            .filter(|l| !l.is_empty() && !l.starts_with('*'))
            .map(str::to_owned)
            .collect())
    }

    pub fn set(host: &str, port: u16) -> Result<()> {
        let port = port.to_string();
        for s in services()? {
            run(NS, &["-setwebproxy", &s, host, &port])?;
            run(NS, &["-setsecurewebproxy", &s, host, &port])?;
            run(NS, &["-setsocksfirewallproxy", &s, host, &port])?;
            let mut args = vec!["-setproxybypassdomains", s.as_str()];
            args.extend(BYPASS);
            run(NS, &args)?;
        }
        Ok(())
    }

    pub fn clear() -> Result<()> {
        for s in services()? {
            for c in [
                "-setwebproxystate",
                "-setsecurewebproxystate",
                "-setsocksfirewallproxystate",
            ] {
                run(NS, &[c, &s, "off"])?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use anyhow::{Result, bail};
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegSetValueExW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn write(values: &[(&str, Option<&str>, Option<u32>)]) -> Result<()> {
        let key_name = wide(KEY);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated name and out pointer.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                key_name.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut key,
            )
        };
        if rc != 0 {
            bail!("opening the Internet Settings registry key failed ({rc})");
        }
        let mut err = 0;
        for (name, s, d) in values {
            let n = wide(name);
            // SAFETY: buffers live across the call; sizes are in bytes.
            let rc = unsafe {
                match (s, d) {
                    (Some(s), _) => {
                        let v = wide(s);
                        RegSetValueExW(
                            key,
                            n.as_ptr(),
                            0,
                            REG_SZ,
                            v.as_ptr().cast(),
                            (v.len() * 2) as u32,
                        )
                    }
                    (_, Some(d)) => {
                        RegSetValueExW(key, n.as_ptr(), 0, REG_DWORD, (d as *const u32).cast(), 4)
                    }
                    _ => 0,
                }
            };
            if rc != 0 {
                err = rc;
            }
        }
        // SAFETY: key was opened above.
        unsafe {
            RegCloseKey(key);
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null(),
                0,
            );
        }
        if err != 0 {
            bail!("writing proxy settings failed ({err})");
        }
        Ok(())
    }

    pub fn set(host: &str, port: u16) -> Result<()> {
        let server = format!("{host}:{port}");
        // 172.16.0.0/12 spelled out: a `172.2*` wildcard would also match public 172.2.x.x and 172.200+.x.x.
        let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
        write(&[
            ("ProxyServer", Some(&server), None),
            ("ProxyOverride", Some(bypass), None),
            ("ProxyEnable", None, Some(1)),
        ])
    }

    pub fn clear() -> Result<()> {
        write(&[("ProxyEnable", None, Some(0))])
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use anyhow::{Result, bail};
    pub fn set(_: &str, _: u16) -> Result<()> {
        bail!("system proxy is not supported on this platform")
    }
    pub fn clear() -> Result<()> {
        Ok(())
    }
}
