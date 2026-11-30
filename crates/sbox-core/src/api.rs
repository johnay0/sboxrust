//! Client for sing-box's Clash-compatible API (`experimental.clash_api`).

use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone)]
pub struct ClashApi {
    base: String,
    secret: String,
    agent: ureq::Agent,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct Traffic {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connections {
    #[serde(default)]
    pub download_total: u64,
    #[serde(default)]
    pub upload_total: u64,
    #[serde(default)]
    pub connections: Option<Vec<Connection>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Connection {
    pub id: String,
    #[serde(default)]
    pub metadata: Value,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
}

impl Connection {
    pub fn host(&self) -> String {
        let m = &self.metadata;
        let host = m["host"]
            .as_str()
            .filter(|h| !h.is_empty())
            .or(m["destinationIP"].as_str())
            .unwrap_or("");
        format!("{host}:{}", m["destinationPort"].as_str().unwrap_or(""))
    }
    pub fn network(&self) -> &str {
        self.metadata["network"].as_str().unwrap_or("")
    }
    pub fn process(&self) -> &str {
        self.metadata["processPath"]
            .as_str()
            .and_then(|p| p.rsplit(['/', '\\']).next())
            .unwrap_or("")
    }
}

fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

impl ClashApi {
    pub fn new(port: u16, secret: &str) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();
        Self {
            base: format!("http://127.0.0.1:{port}"),
            secret: secret.to_owned(),
            agent,
        }
    }

    fn auth(&self) -> String {
        format!("Bearer {}", self.secret)
    }

    fn get_json(&self, path: &str) -> Result<Value> {
        let mut r = self
            .agent
            .get(format!("{}{path}", self.base))
            .header("Authorization", self.auth())
            .call()?;
        let status = r.status();
        let v: Value = r.body_mut().read_json().unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(anyhow!(
                "{}",
                v["message"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| status.to_string())
            ));
        }
        Ok(v)
    }

    pub fn version(&self) -> Result<String> {
        Ok(self.get_json("/version")?["version"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// Switches a selector outbound.
    pub fn select(&self, selector: &str, name: &str) -> Result<()> {
        let r = self
            .agent
            .put(format!("{}/proxies/{}", self.base, enc(selector)))
            .header("Authorization", self.auth())
            .send_json(json!({"name": name}))?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(anyhow!("select {name}: HTTP {}", r.status()))
        }
    }

    pub fn now(&self, selector: &str) -> Result<String> {
        Ok(
            self.get_json(&format!("/proxies/{}", enc(selector)))?["now"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    }

    pub fn set_mode(&self, mode: &str) -> Result<()> {
        let r = self
            .agent
            .patch(format!("{}/configs", self.base))
            .header("Authorization", self.auth())
            .send_json(json!({"mode": mode}))?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(anyhow!("set mode: HTTP {}", r.status()))
        }
    }

    /// URL test through one outbound; milliseconds.
    pub fn delay(&self, name: &str, url: &str, timeout_ms: u64) -> Result<u64> {
        let v = self.get_json(&format!(
            "/proxies/{}/delay?url={}&timeout={timeout_ms}",
            enc(name),
            enc(url)
        ))?;
        v["delay"]
            .as_u64()
            .filter(|d| *d > 0)
            .ok_or_else(|| anyhow!("{}", v["message"].as_str().unwrap_or("timeout")))
    }

    pub fn connections(&self) -> Result<Connections> {
        Ok(serde_json::from_value(self.get_json("/connections")?)?)
    }

    pub fn close_connection(&self, id: &str) -> Result<()> {
        self.agent
            .delete(format!("{}/connections/{}", self.base, enc(id)))
            .header("Authorization", self.auth())
            .call()?;
        Ok(())
    }

    pub fn close_all_connections(&self) -> Result<()> {
        self.agent
            .delete(format!("{}/connections", self.base))
            .header("Authorization", self.auth())
            .call()?;
        Ok(())
    }

    /// Streams `/traffic` (one sample per second) to `f` until `stop` is set or the stream ends.
    pub fn stream_traffic(&self, stop: Arc<AtomicBool>, mut f: impl FnMut(Traffic)) -> Result<()> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(None)
            .proxy(None)
            .build()
            .into();
        let r = agent
            .get(format!("{}/traffic", self.base))
            .header("Authorization", self.auth())
            .call()?;
        let reader = BufReader::new(r.into_body().into_reader());
        for line in reader.lines() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let line = line?;
            if let Ok(t) = serde_json::from_str::<Traffic>(&line) {
                f(t);
            }
        }
        Ok(())
    }

    /// Waits until the API answers.
    pub fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.version() {
                Ok(_) => return Ok(()),
                Err(e) if std::time::Instant::now() >= deadline => {
                    return Err(anyhow!("Clash API not ready: {e}"));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }
}
