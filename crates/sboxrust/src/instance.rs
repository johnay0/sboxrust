//! One running copy per data folder. The first instance listens on a localhost port recorded in
//! `instance.port`; a second launch asks it to show its window and exits.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const HELLO: &str = "sboxrust show";

fn port_file(data_dir: &Path) -> PathBuf {
    data_dir.join("instance.port")
}

fn connect(data_dir: &Path) -> Option<TcpStream> {
    let port = std::fs::read_to_string(port_file(data_dir))
        .ok()?
        .trim()
        .parse::<u16>()
        .ok()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()
}

/// Asks a running instance to show itself; true if one answered.
fn signal_existing(data_dir: &Path) -> bool {
    let Some(mut s) = connect(data_dir) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if writeln!(s, "{HELLO}").is_err() {
        return false;
    }
    let mut reply = String::new();
    BufReader::new(s).read_line(&mut reply).is_ok() && reply.trim() == "ok"
}

pub struct Primary {
    listener: TcpListener,
}

/// Another instance is running and was asked to show its window.
pub struct AlreadyRunning;

/// Becomes the primary instance. `Ok(None)` when the single-instance port could not be opened (the app still
/// runs). With `wait_for_previous`, used by the elevated restart on Windows, the old instance is given time to
/// exit instead of being asked to show itself.
pub fn acquire(
    data_dir: &Path,
    wait_for_previous: bool,
) -> Result<Option<Primary>, AlreadyRunning> {
    if wait_for_previous {
        let deadline = Instant::now() + Duration::from_secs(10);
        while connect(data_dir).is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(300));
        }
    } else if signal_existing(data_dir) {
        return Err(AlreadyRunning);
    }
    let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) else {
        return Ok(None);
    };
    if let Ok(addr) = listener.local_addr() {
        let _ = sbox_core::write_atomic(&port_file(data_dir), addr.port().to_string().as_bytes());
    }
    Ok(Some(Primary { listener }))
}

impl Primary {
    /// Calls `on_show` (from a background thread) whenever another launch asks for the window.
    pub fn serve(self, on_show: impl Fn() + Send + 'static) {
        std::thread::spawn(move || {
            for stream in self.listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut line = String::new();
                if BufReader::new(&s).read_line(&mut line).is_ok() && line.trim() == HELLO {
                    let _ = writeln!(s, "ok");
                    on_show();
                }
            }
        });
    }
}
