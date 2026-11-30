//! URL tests: through a running core's Clash API, or a throwaway core started just for testing.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;

use crate::api::ClashApi;
use crate::config::{build_test, profile_tag};
use crate::model::Profile;
use crate::process::{CoreProcess, check};
use crate::util::{free_port, random_secret, write_atomic};

const PARALLEL: usize = 10;

/// Tests `ids` through `api`, calling `report(id, result)` as each finishes.
pub fn test_via_api(
    api: &ClashApi,
    ids: &[u64],
    url: &str,
    timeout_ms: u64,
    report: &(dyn Fn(u64, Result<u64>) + Sync),
) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..PARALLEL.min(ids.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&id) = ids.get(i) else { break };
                    report(id, api.delay(&profile_tag(id), url, timeout_ms));
                }
            });
        }
    });
}

/// Starts a temporary core holding `profiles` and tests them. Profiles that make the config invalid are
/// reported as errors with the core's message.
pub fn test_standalone(
    core: &Path,
    work_dir: &Path,
    profiles: &[&Profile],
    url: &str,
    timeout_ms: u64,
    report: &(dyn Fn(u64, Result<u64>) + Sync),
) -> Result<()> {
    std::fs::create_dir_all(work_dir)?;
    let cfg_path = work_dir.join("test.json");
    let secret = random_secret();
    // Find the profiles the core accepts: check all at once, split on failure.
    let mut good: Vec<&Profile> = Vec::new();
    let mut pending: Vec<Vec<&Profile>> = vec![profiles.to_vec()];
    while let Some(batch) = pending.pop() {
        if batch.is_empty() {
            continue;
        }
        write_atomic(&cfg_path, build_test(&batch, 1, "x").to_string().as_bytes())?;
        match check(core, &cfg_path) {
            Ok(()) => good.extend(batch),
            Err(e) if batch.len() == 1 => report(batch[0].id, Err(e)),
            Err(_) => {
                let (a, b) = batch.split_at(batch.len() / 2);
                pending.push(a.to_vec());
                pending.push(b.to_vec());
            }
        }
    }
    if good.is_empty() {
        return Ok(());
    }
    let port = free_port()?;
    write_atomic(
        &cfg_path,
        build_test(&good, port, &secret).to_string().as_bytes(),
    )?;
    let (tx, rx) = std::sync::mpsc::channel();
    let mut proc = CoreProcess::start(core, &cfg_path, work_dir, tx)?;
    let logs = Mutex::new(Vec::new());
    let api = ClashApi::new(port, &secret);
    let ready = api.wait_ready(Duration::from_secs(10));
    while let Ok(l) = rx.try_recv() {
        logs.lock().unwrap().push(l);
    }
    if let Err(e) = ready {
        proc.stop();
        let tail = logs.lock().unwrap().join("\n");
        anyhow::bail!("{e}\n{tail}");
    }
    let _ = proc.exited();
    let ids: Vec<u64> = good.iter().map(|p| p.id).collect();
    test_via_api(&api, &ids, url, timeout_ms, report);
    proc.stop();
    Ok(())
}
