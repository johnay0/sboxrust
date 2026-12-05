//! Running the unmodified sing-box binary.
//!
//! Every core this process starts is registered, so [`stop_all`] can stop them all on exit, including one whose
//! connection is still being set up. Each running core also leaves a `core.pid` file in its working folder; if
//! sboxrust dies without stopping it, the next start finds it with [`reap_orphans`]. On Windows, cores are put in
//! a job object that kills them when sboxrust exits, however it exits.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::util::absolute;

/// The oldest sing-box whose configuration format sboxrust generates (new DNS servers, rule actions, endpoints).
pub const MIN_CORE_VERSION: &str = "1.12.0";

/// In a core's working folder: `<core pid> <sboxrust pid>`, then the core's path (see [`reap_orphans`]).
const PID_FILE: &str = "core.pid";

/// Lines of the core's output kept for error messages.
const TAIL_LINES: usize = 40;

fn command(core: &Path) -> Command {
    // Absolute, because the core runs in its own folder (where it finds `libcronet`).
    let core = absolute(core);
    let mut c = Command::new(&core);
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
        .ok_or_else(|| anyhow!("unexpected `sing-box version` output: {text}"))
}

/// The core's version, or an error explaining that it is too old for the configurations sboxrust writes.
pub fn check_version(core: &Path) -> Result<String> {
    let v = version(core)?;
    if crate::download::compare_versions(&v, MIN_CORE_VERSION) == std::cmp::Ordering::Less {
        bail!(
            "sing-box {v} ({}) is too old: sboxrust needs {MIN_CORE_VERSION} or newer. Update it in Settings → Core, or with `sbox core install`",
            core.display()
        );
    }
    Ok(v)
}

/// `sing-box check -c config`; the error carries the core's message.
pub fn check(core: &Path, config: &Path) -> Result<()> {
    let out = command(core)
        .arg("check")
        .arg("--disable-color")
        .arg("-c")
        .arg(absolute(config))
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
    s.lines().map(message_of).collect::<Vec<_>>().join("\n")
}

/// The message of a sing-box log line, without its time and level prefix (`… FATAL[0000] message`).
fn message_of(line: &str) -> &str {
    for level in [
        "FATAL[", "ERROR[", "WARN[", "INFO[", "DEBUG[", "TRACE[", "PANIC[",
    ] {
        if let Some(i) = line.find(level)
            && let Some(j) = line[i..].find("] ")
        {
            return &line[i + j + 2..];
        }
    }
    line
}

// ---------- registry of running cores ----------

static LIVE: Mutex<Vec<Arc<Mutex<Child>>>> = Mutex::new(Vec::new());
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Set by [`stop_all`]: no new core may start.
pub fn shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::SeqCst)
}

/// Asks a still-running child to exit: SIGTERM on Unix (so it can remove its routes), terminate on Windows.
fn terminate(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(None)) {
        return; // exited (and reaped): its pid may already belong to another process
    }
    #[cfg(unix)]
    // SAFETY: plain kill(2) on our own child, which has not been reaped (checked above, under the same lock).
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    #[cfg(not(unix))]
    let _ = child.kill();
}

/// Stops every core this process started and refuses to start new ones. Called on exit; it also covers a core
/// whose connection is still being set up on another thread.
pub fn stop_all() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    let live: Vec<Arc<Mutex<Child>>> = LIVE.lock().map(|l| l.clone()).unwrap_or_default();
    for c in &live {
        if let Ok(mut c) = c.lock() {
            terminate(&mut c);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    for c in &live {
        loop {
            let running = c
                .lock()
                .map(|mut c| matches!(c.try_wait(), Ok(None)))
                .unwrap_or(false);
            if !running {
                break;
            }
            if Instant::now() >= deadline {
                if let Ok(mut c) = c.lock() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub struct CoreProcess {
    child: Arc<Mutex<Child>>,
    pid: u32,
    tail: Arc<Mutex<VecDeque<String>>>,
    pid_file: PathBuf,
    stopped: bool,
}

impl CoreProcess {
    /// Starts `sing-box run`; every output line is sent to `logs`.
    pub fn start(core: &Path, config: &Path, workdir: &Path, logs: Sender<String>) -> Result<Self> {
        if shutting_down() {
            bail!("sboxrust is exiting");
        }
        std::fs::create_dir_all(workdir)?;
        let workdir = absolute(workdir);
        let mut child = command(core)
            .arg("run")
            .arg("--disable-color")
            .arg("-c")
            .arg(absolute(config))
            .arg("-D")
            .arg(&workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", core.display()))?;
        #[cfg(windows)]
        job::assign(&child);
        let pid = child.id();
        let tail = Arc::new(Mutex::new(VecDeque::new()));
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
            let (tx, tail) = (logs.clone(), tail.clone());
            std::thread::spawn(move || forward_output(stream, tx, tail));
        }
        let pid_file = workdir.join(PID_FILE);
        let _ = std::fs::write(
            &pid_file,
            format!(
                "{pid} {}\n{}\n",
                std::process::id(),
                absolute(core).display()
            ),
        );
        let child = Arc::new(Mutex::new(child));
        if let Ok(mut live) = LIVE.lock() {
            live.push(child.clone());
        }
        let mut p = Self {
            child,
            pid,
            tail,
            pid_file,
            stopped: false,
        };
        if shutting_down() {
            // `stop_all` ran while this core was starting.
            p.shutdown();
            bail!("sboxrust is exiting");
        }
        Ok(p)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// `Some(exit code)` once the core has exited.
    pub fn exited(&mut self) -> Option<i32> {
        let r = self.child.lock().ok()?.try_wait();
        match r {
            Ok(Some(s)) => Some(s.code().unwrap_or(-1)),
            Ok(None) => None,
            Err(_) => Some(-1),
        }
    }

    /// The core's last error lines (or its last lines when it logged no error), for error messages.
    pub fn failure_detail(&self) -> String {
        let lines: Vec<String> = self
            .tail
            .lock()
            .map(|t| t.iter().cloned().collect())
            .unwrap_or_default();
        let important: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("FATAL[") || l.contains("ERROR[") || l.starts_with("panic:"))
            .collect();
        let chosen: Vec<&String> = if important.is_empty() {
            lines.iter().collect()
        } else {
            important
        };
        let start = chosen.len().saturating_sub(8);
        chosen[start..]
            .iter()
            .map(|l| message_of(l))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Asks the core to exit (SIGTERM on Unix, so it can undo routes), then kills it after a timeout.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if self.exited().is_none() {
            if let Ok(mut c) = self.child.lock() {
                terminate(&mut c);
            }
            if cfg!(unix) {
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline && self.exited().is_none() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            if let Ok(mut c) = self.child.lock()
                && matches!(c.try_wait(), Ok(None))
            {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        if let Ok(mut live) = LIVE.lock() {
            live.retain(|c| !Arc::ptr_eq(c, &self.child));
        }
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Forwards the core's output line by line. Bytes that are not UTF-8 are replaced, and the pipe is drained until
/// the core closes it even when nobody listens any more: a closed pipe would kill the core on its next log line.
fn forward_output(
    stream: Box<dyn std::io::Read + Send>,
    tx: Sender<String>,
    tail: Arc<Mutex<VecDeque<String>>>,
) {
    let mut r = BufReader::new(stream);
    let mut buf = Vec::new();
    let mut forward = true;
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        if let Ok(mut t) = tail.lock() {
            if t.len() >= TAIL_LINES {
                t.pop_front();
            }
            t.push_back(line.clone());
        }
        if forward && tx.send(line).is_err() {
            forward = false;
        }
    }
}

/// Waits until `127.0.0.1:port` accepts connections, or the core exits.
pub fn wait_port(core: &mut CoreProcess, port: u16, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(code) = core.exited() {
            // Let the output threads catch the last lines.
            std::thread::sleep(Duration::from_millis(150));
            bail!(
                "sing-box exited with code {code}{}",
                with_detail(&core.failure_detail())
            );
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
    bail!(
        "sing-box did not open port {port} in time{}",
        with_detail(&core.failure_detail())
    )
}

fn with_detail(detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!(":\n{detail}")
    }
}

/// Fails with a clear message when another program already uses the mixed port sing-box is about to open
/// (another proxy app, or a core left running).
pub fn ensure_port_free(port: u16, lan: bool) -> Result<()> {
    let busy = || {
        anyhow!(
            "port {port} is already in use by another program (another proxy app, or a sing-box left running). Close it, or change the mixed port in Settings"
        )
    };
    if std::net::TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        Duration::from_millis(300),
    )
    .is_ok()
    {
        return Err(busy());
    }
    let addr: std::net::SocketAddr = if lan {
        (std::net::Ipv6Addr::UNSPECIFIED, port).into()
    } else {
        ([127, 0, 0, 1], port).into()
    };
    match std::net::TcpListener::bind(addr) {
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(busy()),
        // Bound fine, or failed for another reason (e.g. no IPv6) that sing-box will report itself.
        _ => Ok(()),
    }
}

/// Whether a process with this pid exists.
pub fn process_alive(pid: u32) -> bool {
    os::alive(pid)
}

/// Cleans up after a sboxrust that died without stopping its cores: every core recorded in `run_dir` (or one of
/// its subfolders) whose sboxrust is gone is stopped. Returns one message per core stopped.
pub fn reap_orphans(run_dir: &Path) -> Vec<String> {
    let mut dirs = vec![run_dir.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(run_dir) {
        dirs.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
    }
    let mut out = Vec::new();
    for dir in dirs {
        let file = dir.join(PID_FILE);
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let mut lines = text.lines();
        let mut ids = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|t| t.parse::<u32>().ok());
        let (Some(core), Some(owner)) = (ids.next(), ids.next()) else {
            let _ = std::fs::remove_file(&file);
            continue;
        };
        if owner == std::process::id() || os::alive(owner) {
            continue; // still owned (e.g. the GUI, while `sbox` runs on the same data folder)
        }
        let path = PathBuf::from(lines.next().unwrap_or_default().trim());
        if os::alive(core) && os::is_core(core, &path, &absolute(&dir)) {
            if os::kill(core) {
                out.push(format!(
                    "Stopped a sing-box core (pid {core}) left running by an earlier sboxrust"
                ));
            } else {
                out.push(format!(
                    "A sing-box core (pid {core}) left running by an earlier sboxrust could not be stopped; end it in your task manager"
                ));
            }
        }
        let _ = std::fs::remove_file(&file);
        // Throwaway folders of latency tests.
        if dir != run_dir
            && dir
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("test-"))
        {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    out
}

#[cfg(unix)]
mod os {
    use std::path::Path;
    use std::time::{Duration, Instant};

    pub fn alive(pid: u32) -> bool {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only checks whether the process exists.
        let r = unsafe { libc::kill(pid, 0) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    /// Whether `pid` is a sing-box core running in `workdir` (guards against a reused pid). The command line is
    /// used rather than the executable's path, which Linux hides for a core with capabilities.
    pub fn is_core(pid: u32, _path: &Path, workdir: &Path) -> bool {
        let Some(args) = args_of(pid) else {
            return false;
        };
        let dir = workdir.to_string_lossy();
        args.first().is_some_and(|a| {
            Path::new(a)
                .file_name()
                .is_some_and(|n| n == crate::paths::CORE_NAME)
        }) && args.iter().any(|a| a.contains(dir.as_ref()))
    }

    #[cfg(target_os = "linux")]
    fn args_of(pid: u32) -> Option<Vec<String>> {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        Some(
            raw.split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect(),
        )
    }

    /// `ps` joins the arguments with spaces: the first word is the binary, the whole line is searched for the folder.
    #[cfg(not(target_os = "linux"))]
    fn args_of(pid: u32) -> Option<Vec<String>> {
        let out = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "args="])
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if line.is_empty() {
            return None;
        }
        let first = line
            .find(" run ")
            .map_or(line.as_str(), |i| &line[..i])
            .to_owned();
        Some(vec![first, line])
    }

    /// SIGTERM, then SIGKILL after 3 seconds. True once the process is gone.
    pub fn kill(pid: u32) -> bool {
        let Ok(p) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: plain kill(2); the pid was checked to run sing-box just before.
        unsafe { libc::kill(p, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !alive(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // SAFETY: as above.
        unsafe { libc::kill(p, libc::SIGKILL) };
        std::thread::sleep(Duration::from_millis(200));
        !alive(pid)
    }
}

#[cfg(windows)]
mod os {
    use std::path::Path;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    };

    const STILL_ACTIVE: u32 = 259;

    fn open(pid: u32, access: u32) -> Option<HANDLE> {
        // SAFETY: plain handle request; null on failure.
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then_some(h)
    }

    pub fn alive(pid: u32) -> bool {
        let Some(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
            // SAFETY: reads the calling thread's last error.
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        };
        let mut code = 0u32;
        // SAFETY: valid handle and out pointer; the handle is closed after.
        let ok = unsafe { GetExitCodeProcess(h, &mut code) };
        unsafe { CloseHandle(h) };
        ok != 0 && code == STILL_ACTIVE
    }

    pub fn is_core(pid: u32, path: &Path, _workdir: &Path) -> bool {
        let Some(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
            return false;
        };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: the buffer holds `len` u16s; the handle is closed after.
        let ok = unsafe {
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return false;
        }
        let exe = String::from_utf16_lossy(&buf[..len as usize]);
        let exe = Path::new(&exe);
        if path.as_os_str().is_empty() {
            exe.file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(crate::paths::CORE_NAME))
        } else {
            exe.to_string_lossy()
                .eq_ignore_ascii_case(&path.to_string_lossy())
        }
    }

    pub fn kill(pid: u32) -> bool {
        let Some(h) = open(pid, PROCESS_TERMINATE) else {
            return false;
        };
        // SAFETY: valid handle with terminate rights; closed after.
        let ok = unsafe { TerminateProcess(h, 1) };
        unsafe { CloseHandle(h) };
        ok != 0
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    use std::path::Path;
    pub fn alive(_: u32) -> bool {
        true
    }
    pub fn is_core(_: u32, _: &Path, _: &Path) -> bool {
        false
    }
    pub fn kill(_: u32) -> bool {
        false
    }
}

/// Windows: every core goes into one job object that kills its processes when sboxrust's handle to it closes,
/// which happens however sboxrust exits (crash, Task Manager, logoff).
#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;

    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    /// The job handle, as an integer so it can live in a static. Never closed: the OS closes it at exit.
    static JOB: OnceLock<Option<usize>> = OnceLock::new();

    fn job() -> Option<usize> {
        *JOB.get_or_init(|| {
            // SAFETY: an anonymous job object; the limit struct is plain data, zero-initialised then filled.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                (ok != 0).then_some(h as usize)
            }
        })
    }

    pub fn assign(child: &std::process::Child) {
        if let Some(j) = job() {
            // SAFETY: both handles are valid; failure only means the core is not tied to sboxrust's lifetime.
            unsafe {
                AssignProcessToJobObject(j as _, child.as_raw_handle() as _);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_prefixes_are_stripped() {
        assert_eq!(
            message_of(
                "+0000 2026-01-01 00:00:00 FATAL[0000] start service: bind: address already in use"
            ),
            "start service: bind: address already in use"
        );
        assert_eq!(message_of("plain line"), "plain line");
    }

    #[test]
    fn orphans_of_a_live_owner_are_kept() {
        let dir = std::env::temp_dir().join(format!("sbox-reap-{}", crate::util::random_secret()));
        std::fs::create_dir_all(dir.join("test-x")).unwrap();
        // Owned by this (live) process: left alone.
        std::fs::write(
            dir.join(PID_FILE),
            format!("1 {}\n/x/sing-box\n", std::process::id()),
        )
        .unwrap();
        // Garbage: removed.
        std::fs::write(dir.join("test-x").join(PID_FILE), "junk").unwrap();
        assert!(reap_orphans(&dir).is_empty());
        assert!(dir.join(PID_FILE).exists());
        assert!(!dir.join("test-x").join(PID_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
