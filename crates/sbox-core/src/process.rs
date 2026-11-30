//! Running the unmodified sing-box binary.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

fn command(core: &Path) -> Command {
    let mut c = Command::new(core);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    if let Some(dir) = core.parent() {
        c.current_dir(dir);
    }
    c
}

/// `sing-box version` → `1.14.6`.
pub fn version(core: &Path) -> Result<String> {
    let out = command(core)
        .arg("version")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", core.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()
        .and_then(|l| l.strip_prefix("sing-box version "))
        .map(|v| v.trim().to_owned())
        .ok_or_else(|| anyhow::anyhow!("unexpected `sing-box version` output: {text}"))
}

/// `sing-box check -c config`; the error carries the core's message.
pub fn check(core: &Path, config: &Path) -> Result<()> {
    let out = command(core)
        .arg("check")
        .arg("--disable-color")
        .arg("-c")
        .arg(config)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", core.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    }
    bail!("{}", strip_log_prefix(&msg))
}

fn strip_log_prefix(s: &str) -> String {
    s.lines()
        .map(|l| l.split_once("FATAL[0000] ").map_or(l, |(_, m)| m))
        .collect::<Vec<_>>()
        .join("\n")
}

pub struct CoreProcess {
    child: Child,
    pub config: PathBuf,
    pub started: Instant,
}

impl CoreProcess {
    /// Starts `sing-box run`; every output line is sent to `logs`.
    pub fn start(core: &Path, config: &Path, workdir: &Path, logs: Sender<String>) -> Result<Self> {
        std::fs::create_dir_all(workdir)?;
        let mut child = command(core)
            .arg("run")
            .arg("--disable-color")
            .arg("-c")
            .arg(config)
            .arg("-D")
            .arg(workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", core.display()))?;
        for stream in [
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let tx = logs.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Ok(Self {
            child,
            config: config.to_path_buf(),
            started: Instant::now(),
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// `Some(exit code)` once the core has exited.
    pub fn exited(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(s)) => Some(s.code().unwrap_or(-1)),
            Ok(None) => None,
            Err(_) => Some(-1),
        }
    }

    /// Asks the core to exit (SIGTERM on Unix, so it can undo routes), then kills it after a timeout.
    pub fn stop(mut self) {
        if self.exited().is_some() {
            return;
        }
        #[cfg(unix)]
        {
            // SAFETY: plain kill(2) on our own child's pid.
            unsafe {
                libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if self.exited().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Waits until `127.0.0.1:port` accepts connections, or the core exits.
pub fn wait_port(core: &mut CoreProcess, port: u16, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(code) = core.exited() {
            bail!("sing-box exited with code {code}");
        }
        if std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], port).into(),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("sing-box did not open port {port} in time")
}
