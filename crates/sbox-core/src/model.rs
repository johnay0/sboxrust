//! Groups and profiles, persisted as `profiles.json` in the data directory.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::link::Parsed;
use crate::sub::SubInfo;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: u64,
    pub group: u64,
    pub name: String,
    /// A sing-box outbound or endpoint, without `tag`.
    pub outbound: Value,
    /// Helper outbounds referenced by `detour` (tags are local to this profile).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<Value>,
    /// Last URL test: milliseconds, or negative when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<i64>,
}

impl Profile {
    pub fn kind(&self) -> &str {
        self.outbound["type"].as_str().unwrap_or("?")
    }

    pub fn address(&self) -> String {
        let o = &self.outbound;
        let (host, port) = if let Some(peer) = o["peers"].get(0) {
            (peer["address"].as_str(), peer["port"].as_u64())
        } else if let Some(d) = self.extra.first() {
            (d["server"].as_str(), d["server_port"].as_u64())
        } else {
            (o["server"].as_str(), o["server_port"].as_u64())
        };
        match (host, port) {
            (Some(h), Some(p)) if h.contains(':') => format!("[{h}]:{p}"),
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => String::new(),
        }
    }

    /// Transport and security summary, e.g. `ws+tls`, `reality`.
    pub fn summary(&self) -> String {
        let o = &self.outbound;
        let mut parts = Vec::new();
        if let Some(t) = o["transport"]["type"].as_str() {
            parts.push(t.to_owned());
        }
        if o["tls"]["reality"]["enabled"].as_bool() == Some(true) {
            parts.push("reality".into());
        } else if o["tls"]["enabled"].as_bool() == Some(true) {
            parts.push("tls".into());
        }
        if let Some(f) = o["flow"].as_str().filter(|f| !f.is_empty()) {
            parts.push(f.trim_start_matches("xtls-rprx-").into());
        }
        if o["detour"].is_string() {
            parts.push("chain".into());
        }
        parts.join("+")
    }

    pub fn share_link(&self) -> Option<String> {
        crate::link::to_share_link(&self.name, &self.outbound, &self.extra)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Group {
    pub id: u64,
    pub name: String,
    /// Subscription URL; empty for manual groups.
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub info: Option<SubInfo>,
    /// Unix seconds of the last successful update.
    #[serde(default)]
    pub updated_at: u64,
    /// Auto-update interval in hours; 0 = manual.
    #[serde(default)]
    pub auto_update_hours: u32,
    /// User-Agent sent when fetching this subscription; empty = the one in Settings. Providers pick the format
    /// (and sometimes the node list) by User-Agent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Store {
    pub next_id: u64,
    pub groups: Vec<Group>,
    pub profiles: Vec<Profile>,
    pub selected: Option<u64>,
    #[serde(skip)]
    path: PathBuf,
}

pub const DEFAULT_GROUP: u64 = 1;

impl Default for Store {
    fn default() -> Self {
        Self {
            next_id: 2,
            groups: vec![Group {
                id: DEFAULT_GROUP,
                name: "Default".into(),
                ..Default::default()
            }],
            profiles: Vec::new(),
            selected: None,
            path: PathBuf::new(),
        }
    }
}

impl Store {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("profiles.json");
        let mut s: Store = if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
        } else {
            Store::default()
        };
        if s.groups.is_empty() {
            s.groups = Store::default().groups;
        }
        s.path = path;
        Ok(s)
    }

    pub fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        crate::write_atomic(&self.path, serde_json::to_string_pretty(self)?.as_bytes())
    }

    fn alloc(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn add_group(&mut self, name: &str, url: &str) -> u64 {
        let id = self.alloc();
        self.groups.push(Group {
            id,
            name: name.into(),
            url: url.into(),
            ..Default::default()
        });
        id
    }

    pub fn add_profiles(&mut self, group: u64, parsed: Vec<Parsed>) -> Vec<u64> {
        parsed
            .into_iter()
            .map(|p| {
                let id = self.alloc();
                self.profiles.push(Profile {
                    id,
                    group,
                    name: p.name,
                    outbound: p.outbound,
                    extra: p.extra,
                    latency: None,
                });
                id
            })
            .collect()
    }

    /// Splits `parsed` into the profiles not already in `group` (nor earlier in `parsed`) and the number of
    /// duplicates left out. A duplicate has the same outbound (server, credentials, transport…) whatever its name.
    pub fn without_duplicates(&self, group: u64, parsed: Vec<Parsed>) -> (Vec<Parsed>, usize) {
        let key = |outbound: &serde_json::Value, extra: &[serde_json::Value]| {
            let mut o = outbound.clone();
            if let Some(m) = o.as_object_mut() {
                m.remove("tag");
            }
            serde_json::to_string(&(o, extra)).unwrap_or_default()
        };
        let mut seen: std::collections::HashSet<String> = self
            .in_group(group)
            .map(|p| key(&p.outbound, &p.extra))
            .collect();
        let total = parsed.len();
        let fresh: Vec<Parsed> = parsed
            .into_iter()
            .filter(|p| seen.insert(key(&p.outbound, &p.extra)))
            .collect();
        let dropped = total - fresh.len();
        (fresh, dropped)
    }

    /// Replaces a subscription group's profiles, keeping the ids (and so the selection) of unchanged names.
    /// Does nothing if the group no longer exists (e.g. deleted while its update was downloading).
    pub fn replace_group_profiles(&mut self, group: u64, parsed: Vec<Parsed>) {
        if self.group(group).is_none() {
            return;
        }
        let old: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| p.group == group)
            .cloned()
            .collect();
        self.profiles.retain(|p| p.group != group);
        let mut used = std::collections::HashSet::new();
        for p in parsed {
            let reuse = old
                .iter()
                .find(|o| o.name == p.name && !used.contains(&o.id))
                .map(|o| (o.id, o.latency));
            let (id, latency) = match reuse {
                Some((id, l)) => (id, l),
                None => (self.alloc(), None),
            };
            used.insert(id);
            self.profiles.push(Profile {
                id,
                group,
                name: p.name,
                outbound: p.outbound,
                extra: p.extra,
                latency,
            });
        }
        if let Some(sel) = self.selected
            && self.profile(sel).is_none()
        {
            self.selected = None;
        }
    }

    pub fn group(&self, id: u64) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    pub fn group_mut(&mut self, id: u64) -> Option<&mut Group> {
        self.groups.iter_mut().find(|g| g.id == id)
    }

    pub fn profile(&self, id: u64) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn profile_mut(&mut self, id: u64) -> Option<&mut Profile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn in_group(&self, group: u64) -> impl Iterator<Item = &Profile> {
        self.profiles.iter().filter(move |p| p.group == group)
    }

    pub fn remove_profiles(&mut self, ids: &[u64]) {
        self.profiles.retain(|p| !ids.contains(&p.id));
        if self.selected.is_some_and(|s| ids.contains(&s)) {
            self.selected = None;
        }
    }

    pub fn remove_group(&mut self, id: u64) {
        let ids: Vec<u64> = self.in_group(id).map(|p| p.id).collect();
        self.remove_profiles(&ids);
        self.groups.retain(|g| g.id != id);
        if self.groups.is_empty() {
            self.groups = Store::default().groups;
        }
    }
}
