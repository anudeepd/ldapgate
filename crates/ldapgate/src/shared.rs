//! Optional cross-process revocation and rate-limit state.
//!
//! The in-memory maps stay authoritative for this process. When a path is
//! configured, each change is also written to a small JSON file under a file
//! lock, and each lookup also reads that file. A missing or corrupt file is
//! treated as empty so a damaged state file cannot lock every user out.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::warn;

const MAX_RATE_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug)]
pub struct RatePolicy {
    pub max_failures: u32,
    pub window_seconds: u64,
    pub lockout_seconds: u64,
}

#[derive(Debug, Default)]
struct CachedSnapshot<T> {
    stamp: Option<(SystemTime, u64)>,
    data: T,
}

#[derive(Clone, Debug, Default)]
pub struct RevocationStore {
    path: Option<Arc<PathBuf>>,
    entries: Arc<DashMap<String, u64>>,
    local_only: Arc<DashMap<String, u64>>,
    cache: Arc<RwLock<CachedSnapshot<RevocationMap>>>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
struct RevocationMap(HashMap<String, u64>);

impl<'de> serde::Deserialize<'de> for RevocationMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = HashMap::<String, serde_json::Value>::deserialize(deserializer)?;
        let mut map = HashMap::with_capacity(raw.len());
        for (key, value) in raw {
            let ts = parse_timestamp(&value)
                .ok_or_else(|| serde::de::Error::custom("invalid revocation timestamp"))?;
            map.insert(key, ts);
        }
        Ok(Self(map))
    }
}

fn parse_timestamp(value: &serde_json::Value) -> Option<u64> {
    if let Some(int) = value.as_u64() {
        return Some(int);
    }
    value
        .as_f64()
        .filter(|num| num.is_finite() && *num >= 0.0)
        .map(|num| num.ceil() as u64)
}

impl RevocationStore {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path: path.map(Arc::new),
            entries: Arc::new(DashMap::new()),
            local_only: Arc::new(DashMap::new()),
            cache: Arc::new(RwLock::new(CachedSnapshot::default())),
        }
    }

    pub fn has_shared_state(&self) -> bool {
        self.path.is_some()
    }

    pub fn revoke(&self, key: &str, expiry: u64) {
        let now = now_unix();
        self.entries.insert(key.to_string(), expiry);
        if let Some(path) = &self.path {
            let written = update_shared(path, |state: &mut RevocationMap| {
                state.0.retain(|_, expiry| *expiry > now);
                state.0.insert(key.to_string(), expiry);
            });
            if written {
                self.local_only.remove(key);
                invalidate_cache(&self.cache);
            } else {
                self.local_only.insert(key.to_string(), expiry);
            }
        }
    }

    pub fn revoke_user(&self, username: &str, expiry: u64) {
        self.revoke(&user_key(username), expiry);
    }

    pub fn remove(&self, key: &str) {
        self.entries.remove(key);
        self.local_only.remove(key);
        if let Some(path) = &self.path {
            let written = update_shared(path, |state: &mut RevocationMap| {
                state.0.remove(key);
            });
            if written {
                invalidate_cache(&self.cache);
            }
        }
    }

    pub fn remove_user(&self, username: &str) {
        self.remove(&user_key(username));
    }

    pub fn contains(&self, key: &str, now: u64) -> bool {
        if self.local_only.get(key).is_some_and(|expiry| *expiry > now) {
            return true;
        }
        if let Some(path) = &self.path
            && let Some(state) = read_cached_snapshot(path, &self.cache)
        {
            return state.0.get(key).is_some_and(|expiry| *expiry > now);
        }
        self.entries.get(key).is_some_and(|expiry| *expiry > now)
    }

    pub fn contains_user(&self, username: &str, now: u64) -> bool {
        self.contains(&user_key(username), now)
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct RateEntry {
    #[serde(default)]
    pub failures: Vec<u64>,
    #[serde(default)]
    pub locked_until: Option<u64>,
}

impl RateEntry {
    fn prune(&mut self, now: u64, window: u64) {
        self.failures
            .retain(|seen| now.saturating_sub(*seen) < window);
        if self.locked_until.is_some_and(|until| until <= now) {
            self.locked_until = None;
            self.failures.clear();
        }
    }

    fn locked_for(&self, now: u64) -> Option<u64> {
        self.locked_until
            .filter(|until| *until > now)
            .map(|until| until - now)
    }

    fn record_failure(&mut self, now: u64, policy: RatePolicy) {
        self.prune(now, policy.window_seconds);
        self.failures.push(now);
        if self.failures.len() >= policy.max_failures.max(1) as usize {
            self.locked_until = Some(now + policy.lockout_seconds.max(1));
            self.failures.clear();
        }
    }
}

#[derive(Clone, Debug, Default)]
struct SharedRateState(HashMap<String, RateEntry>);

#[derive(serde::Deserialize)]
struct PythonRateSchema {
    #[serde(default)]
    failures: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    lockouts: HashMap<String, serde_json::Value>,
    #[serde(default)]
    user_failures: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    user_lockouts: HashMap<String, serde_json::Value>,
}

fn insert_rate_part(
    failures: &mut HashMap<String, Vec<u64>>,
    lockouts: &mut HashMap<String, u64>,
    key: String,
    entry: &RateEntry,
) {
    if !entry.failures.is_empty() {
        failures.insert(key.clone(), entry.failures.clone());
    }
    if let Some(until) = entry.locked_until {
        lockouts.insert(key, until);
    }
}

impl serde::Serialize for SharedRateState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Out {
            failures: HashMap<String, Vec<u64>>,
            lockouts: HashMap<String, u64>,
            user_failures: HashMap<String, Vec<u64>>,
            user_lockouts: HashMap<String, u64>,
        }
        let mut out = Out {
            failures: HashMap::new(),
            lockouts: HashMap::new(),
            user_failures: HashMap::new(),
            user_lockouts: HashMap::new(),
        };
        for (key, entry) in &self.0 {
            if let Some(ip) = key.strip_prefix("ip:") {
                insert_rate_part(&mut out.failures, &mut out.lockouts, ip.to_string(), entry);
            } else if let Some(user) = key.strip_prefix("user:") {
                insert_rate_part(
                    &mut out.user_failures,
                    &mut out.user_lockouts,
                    user.to_string(),
                    entry,
                );
            }
        }
        out.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for SharedRateState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let is_python = ["failures", "lockouts", "user_failures", "user_lockouts"]
            .iter()
            .any(|key| raw.contains_key(*key));
        if is_python {
            let py: PythonRateSchema = serde_json::from_value(serde_json::Value::Object(raw))
                .map_err(serde::de::Error::custom)?;
            let mut map: HashMap<String, RateEntry> = HashMap::new();
            for (ip, list) in py.failures {
                map.entry(format!("ip:{ip}")).or_default().failures =
                    list.iter().filter_map(parse_timestamp).collect();
            }
            for (ip, ts) in py.lockouts {
                if let Some(until) = parse_timestamp(&ts) {
                    map.entry(format!("ip:{ip}")).or_default().locked_until = Some(until);
                }
            }
            for (user, list) in py.user_failures {
                map.entry(user_key(&user)).or_default().failures =
                    list.iter().filter_map(parse_timestamp).collect();
            }
            for (user, ts) in py.user_lockouts {
                if let Some(until) = parse_timestamp(&ts) {
                    map.entry(user_key(&user)).or_default().locked_until = Some(until);
                }
            }
            return Ok(Self(map));
        }
        let legacy: HashMap<String, RateEntry> =
            serde_json::from_value(serde_json::Value::Object(raw))
                .map_err(serde::de::Error::custom)?;
        Ok(Self(legacy))
    }
}

#[derive(Clone, Debug)]
pub struct RateLimiter {
    path: Option<Arc<PathBuf>>,
    entries: Arc<DashMap<String, RateEntry>>,
    local_only: Arc<DashMap<String, RateEntry>>,
    cache: Arc<RwLock<CachedSnapshot<SharedRateState>>>,
    policy: RatePolicy,
}

impl RateLimiter {
    pub fn new(path: Option<PathBuf>, policy: RatePolicy) -> Self {
        Self {
            path: path.map(Arc::new),
            entries: Arc::new(DashMap::new()),
            local_only: Arc::new(DashMap::new()),
            cache: Arc::new(RwLock::new(CachedSnapshot::default())),
            policy,
        }
    }

    pub fn has_shared_state(&self) -> bool {
        self.path.is_some()
    }

    pub fn check(&self, ip: &str, username: &str) -> Result<(), u64> {
        let now = now_unix();
        let keys = rate_keys(ip, username);
        for key in &keys {
            if let Some(entry) = self.local_only.get(key)
                && let Some(wait) = entry.locked_for(now)
            {
                return Err(wait);
            }
        }
        if let Some(path) = &self.path
            && let Some(state) = read_cached_snapshot(path, &self.cache)
        {
            for key in &keys {
                if let Some(wait) = state.0.get(key).and_then(|entry| entry.locked_for(now)) {
                    return Err(wait);
                }
            }
            return Ok(());
        }
        for key in &keys {
            if let Some(entry) = self.entries.get(key)
                && let Some(wait) = entry.locked_for(now)
            {
                return Err(wait);
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, ip: &str, username: &str) {
        let now = now_unix();
        let keys = rate_keys(ip, username);
        self.cap_local(now);
        for key in &keys {
            let mut entry = self.entries.entry(key.clone()).or_default();
            entry.record_failure(now, self.policy);
        }
        if let Some(path) = &self.path {
            let policy = self.policy;
            let written = update_shared(path, |state: &mut SharedRateState| {
                prune_rate_state(&mut state.0, now, policy);
                for key in &keys {
                    state
                        .0
                        .entry(key.clone())
                        .or_default()
                        .record_failure(now, policy);
                }
            });
            if written {
                for key in &keys {
                    self.local_only.remove(key);
                }
                invalidate_cache(&self.cache);
            } else {
                for key in &keys {
                    let mut entry = self.local_only.entry(key.clone()).or_default();
                    entry.record_failure(now, self.policy);
                }
            }
        }
    }

    pub fn record_success(&self, ip: &str, username: &str) {
        let keys = rate_keys(ip, username);
        for key in &keys {
            self.entries.remove(key);
            self.local_only.remove(key);
        }
        if let Some(path) = &self.path {
            let written = update_shared(path, |state: &mut SharedRateState| {
                for key in &keys {
                    state.0.remove(key);
                }
            });
            if written {
                invalidate_cache(&self.cache);
            }
        }
    }

    fn cap_local(&self, now: u64) {
        if self.entries.len() <= MAX_RATE_ENTRIES {
            return;
        }
        self.entries.retain(|_, entry| {
            entry.locked_until.is_some_and(|until| until > now)
                || entry
                    .failures
                    .last()
                    .is_some_and(|seen| now.saturating_sub(*seen) < self.policy.window_seconds)
        });
        if self.entries.len() <= MAX_RATE_ENTRIES {
            return;
        }
        let mut keys = self
            .entries
            .iter()
            .map(|entry| {
                let last = entry
                    .value()
                    .failures
                    .last()
                    .copied()
                    .or(entry.value().locked_until)
                    .unwrap_or(now);
                (entry.key().clone(), last)
            })
            .collect::<Vec<_>>();
        keys.sort_by_key(|(_, last)| *last);
        let remove = self.entries.len() - MAX_RATE_ENTRIES / 2;
        for (key, _) in keys.into_iter().take(remove) {
            self.entries.remove(&key);
        }
    }
}

fn rate_keys(ip: &str, username: &str) -> Vec<String> {
    let mut keys = vec![format!("ip:{ip}")];
    if !username.trim().is_empty() {
        keys.push(format!("user:{}", username.to_ascii_lowercase()));
    }
    keys
}

fn user_key(username: &str) -> String {
    format!("user:{}", username.to_ascii_lowercase())
}

fn prune_rate_state(state: &mut HashMap<String, RateEntry>, now: u64, policy: RatePolicy) {
    state.retain(|_, entry| {
        entry.prune(now, policy.window_seconds);
        !entry.failures.is_empty() || entry.locked_until.is_some_and(|until| until > now)
    });
    if state.len() <= MAX_RATE_ENTRIES {
        return;
    }
    let mut keys = state
        .iter()
        .map(|(key, entry)| {
            let last = entry
                .failures
                .last()
                .copied()
                .or(entry.locked_until)
                .unwrap_or(now);
            (key.clone(), last)
        })
        .collect::<Vec<_>>();
    keys.sort_by_key(|(_, last)| *last);
    let remove = state.len() - MAX_RATE_ENTRIES / 2;
    for (key, _) in keys.into_iter().take(remove) {
        state.remove(&key);
    }
}

fn invalidate_cache<T>(cache: &RwLock<CachedSnapshot<T>>) {
    let mut guard = cache
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.stamp = None;
}

fn read_cached_snapshot<T>(path: &Path, cache: &RwLock<CachedSnapshot<T>>) -> Option<T>
where
    T: Clone + DeserializeOwned,
{
    let metadata = std::fs::metadata(path).ok()?;
    let stamp = metadata
        .modified()
        .ok()
        .map(|mtime| (mtime, metadata.len()));
    if let Some(stamp) = stamp {
        let guard = cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.stamp == Some(stamp) {
            return Some(guard.data.clone());
        }
    }
    let data = read_shared_locked::<T>(path)?;
    let mut guard = cache
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.stamp = stamp;
    guard.data = data.clone();
    Some(data)
}

fn read_shared_locked<T: DeserializeOwned>(path: &Path) -> Option<T> {
    if !path.exists() {
        return None;
    }
    if let Ok(lock) = open_lock_file(path, false)
        && lock.lock_shared().is_ok()
    {
        let value = read_shared::<T>(path);
        let _ = lock.unlock();
        return value;
    }
    read_shared::<T>(path)
}

fn read_shared<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(value) => Some(value),
        Err(error) => {
            let path = path.display();
            warn!("ignoring corrupt shared auth state at {path}: {error}");
            None
        }
    }
}

fn open_lock_file(path: &Path, create: bool) -> std::io::Result<std::fs::File> {
    let lock_path = path.with_file_name(format!(
        "{}.lock",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state")
    ));
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(create);
    #[cfg(unix)]
    if create {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(&lock_path)
}

fn update_shared<T>(path: &Path, update: impl FnOnce(&mut T)) -> bool
where
    T: Default + DeserializeOwned + Serialize,
{
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Err(error) = std::fs::create_dir_all(parent) {
        let parent = parent.display();
        warn!("could not create shared auth state directory {parent}: {error}");
        return false;
    }
    let Ok(lock) = open_lock_file(path, true) else {
        let lock_path = path.display();
        warn!("could not open shared auth state lock for {lock_path}");
        return false;
    };
    if let Err(error) = lock_exclusive(&lock) {
        let lock_path = path.display();
        warn!("could not lock shared auth state for {lock_path}: {error}");
        return false;
    }
    let mut state = read_shared::<T>(path).unwrap_or_default();
    update(&mut state);
    let written = match write_state(path, &state) {
        Ok(()) => true,
        Err(error) => {
            let path = path.display();
            warn!("could not write shared auth state {path}: {error}");
            false
        }
    };
    let _ = lock.unlock();
    written
}

#[cfg(test)]
thread_local! {
    static FAIL_LOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn write_bytes(file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_WRITE.with(|flag| flag.get()) {
        return Err(std::io::Error::other("injected write failure"));
    }
    file.write_all(bytes)
}

fn sync_file(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_SYNC.with(|flag| flag.get()) {
        return Err(std::io::Error::other("injected sync failure"));
    }
    file.sync_all()
}

fn lock_exclusive(lock: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_LOCK.with(|flag| flag.get()) {
        return Err(std::io::Error::other("injected lock failure"));
    }
    lock.lock()
}

fn write_state<T: Serialize>(path: &Path, state: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(state)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let temp = parent.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        write_bytes(&mut file, &bytes)?;
        sync_file(&file)?;
        drop(file);
        std::fs::rename(&temp, path)?;
        let _ = std::fs::File::open(parent).and_then(|directory| directory.sync_all());
        Ok(())
    })();
    let _ = std::fs::remove_file(&temp);
    result
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_is_visible_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let first = RevocationStore::new(Some(path.clone()));
        let second = RevocationStore::new(Some(path));
        first.revoke("sid", now_unix() + 60);
        assert!(second.contains("sid", now_unix()));
        first.remove("sid");
        assert!(!second.contains("sid", now_unix()));
    }

    #[test]
    fn user_revocation_is_visible_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let first = RevocationStore::new(Some(path.clone()));
        let second = RevocationStore::new(Some(path));
        first.revoke_user("Alice", now_unix() + 60);
        assert!(second.contains_user("alice", now_unix()));
        first.remove_user("ALICE");
        assert!(!second.contains_user("alice", now_unix()));
    }

    #[test]
    fn rate_lockout_is_visible_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rate.json");
        let policy = RatePolicy {
            max_failures: 2,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let first = RateLimiter::new(Some(path.clone()), policy);
        let second = RateLimiter::new(Some(path), policy);
        first.record_failure("1.2.3.4", "alice");
        assert!(second.check("1.2.3.4", "alice").is_ok());
        first.record_failure("1.2.3.4", "alice");
        assert!(second.check("1.2.3.4", "alice").is_err());
        second.record_success("1.2.3.4", "alice");
        assert!(first.check("1.2.3.4", "alice").is_ok());
    }

    #[test]
    fn corrupt_shared_state_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rate.json");
        std::fs::write(&path, b"not json").unwrap();
        let limiter = RateLimiter::new(
            Some(path),
            RatePolicy {
                max_failures: 1,
                window_seconds: 60,
                lockout_seconds: 60,
            },
        );
        assert!(limiter.check("1.2.3.4", "alice").is_ok());
        limiter.record_failure("1.2.3.4", "alice");
        assert!(limiter.check("1.2.3.4", "alice").is_err());
    }

    #[test]
    fn expired_entries_are_not_visible() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(Some(dir.path().join("revoked.json")));
        store.revoke("sid", now_unix().saturating_sub(1));
        assert!(!store.contains("sid", now_unix()));
        store.revoke_user("alice", now_unix().saturating_sub(1));
        assert!(!store.contains_user("alice", now_unix()));
    }

    #[test]
    fn local_and_shared_rate_maps_are_capped() {
        let policy = RatePolicy {
            max_failures: 1,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = RateLimiter::new(None, policy);
        let now = now_unix();
        for index in 0..10_001 {
            limiter.entries.insert(
                format!("ip:10.0.0.{index}"),
                RateEntry {
                    failures: vec![now],
                    locked_until: None,
                },
            );
        }
        limiter.cap_local(now);
        assert!(limiter.entries.len() <= 5_000);
        limiter.entries.clear();
        for index in 0..10_001 {
            limiter.entries.insert(
                format!("ip:expired{index}"),
                RateEntry {
                    failures: vec![now.saturating_sub(120)],
                    locked_until: None,
                },
            );
        }
        limiter.cap_local(now);
        assert!(limiter.entries.is_empty());

        let mut state = HashMap::new();
        for index in 0..10_001 {
            state.insert(
                format!("ip:10.0.0.{index}"),
                RateEntry {
                    failures: vec![now],
                    locked_until: None,
                },
            );
        }
        prune_rate_state(&mut state, now, policy);
        assert!(state.len() <= 5_000);
    }

    #[test]
    fn a_missing_lock_directory_falls_back_to_local_state() {
        let policy = RatePolicy {
            max_failures: 1,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("rate.json");
        let limiter = RateLimiter::new(Some(path), policy);
        limiter.record_failure("1.2.3.4", "alice");
        assert!(limiter.check("1.2.3.4", "alice").is_err());
    }

    #[test]
    fn write_state_reports_a_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("state.json");
        assert!(write_state(&path, &HashMap::from([("a".to_string(), 1_u64)])).is_err());
    }

    #[test]
    fn expired_lockouts_and_small_maps_take_the_fast_path() {
        let mut entry = RateEntry {
            failures: vec![1],
            locked_until: Some(1),
        };
        entry.prune(now_unix(), 60);
        assert!(entry.locked_until.is_none());
        let limiter = RateLimiter::new(
            None,
            RatePolicy {
                max_failures: 2,
                window_seconds: 60,
                lockout_seconds: 60,
            },
        );
        limiter.cap_local(now_unix());
        let store = RevocationStore::new(None);
        store.revoke("sid", now_unix() + 60);
        assert!(store.contains("sid", now_unix()));
    }

    #[test]
    fn shared_state_write_failures_are_logged_and_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let parent_file = dir.path().join("parent-file");
        std::fs::write(&parent_file, b"x").unwrap();
        let path = parent_file.join("state.json");
        update_shared::<HashMap<String, u64>>(&path, no_op);
        assert!(!path.exists());

        let path = dir.path().join("state.json");
        std::fs::create_dir(&path).unwrap();
        update_shared::<HashMap<String, u64>>(&path, |state| {
            state.insert("x".to_string(), 1);
        });

        let path = dir.path().join("locked.json");
        std::fs::create_dir(path.with_file_name("locked.json.lock")).unwrap();
        update_shared::<HashMap<String, u64>>(&path, no_op);
    }

    #[test]
    fn in_memory_fallback_still_locks() {
        let limiter = RateLimiter::new(
            None,
            RatePolicy {
                max_failures: 1,
                window_seconds: 60,
                lockout_seconds: 60,
            },
        );
        limiter.record_failure("1.2.3.4", "alice");
        assert!(limiter.check("1.2.3.4", "alice").is_err());
        limiter.record_success("1.2.3.4", "alice");
        assert!(limiter.check("1.2.3.4", "alice").is_ok());
    }

    #[inline(never)]
    fn no_op(state: &mut HashMap<String, u64>) {
        state.shrink_to_fit();
    }

    #[test]
    fn a_valid_state_update_executes_the_no_op_callback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        update_shared::<HashMap<String, u64>>(&path, no_op);
        assert!(path.exists());
    }

    #[test]
    fn shared_lockouts_are_visible_before_the_local_map() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rate.json");
        let now = now_unix();
        let state = HashMap::from([(
            "ip:1.2.3.4".to_string(),
            RateEntry {
                failures: vec![now],
                locked_until: Some(now.saturating_add(60)),
            },
        )]);
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        let limiter = RateLimiter::new(
            Some(path),
            RatePolicy {
                max_failures: 1,
                window_seconds: 60,
                lockout_seconds: 60,
            },
        );
        assert!(limiter.check("1.2.3.4", "alice").is_err());
    }

    #[test]
    fn blank_usernames_only_use_the_ip_key() {
        assert_eq!(rate_keys("1.2.3.4", ""), vec!["ip:1.2.3.4"]);
        assert_eq!(rate_keys("1.2.3.4", "   "), vec!["ip:1.2.3.4"]);
        assert_eq!(
            rate_keys("1.2.3.4", "Alice"),
            vec!["ip:1.2.3.4", "user:alice"]
        );
    }

    #[test]
    fn unusable_shared_state_paths_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocked");
        std::fs::write(&blocker, b"file").unwrap();
        let store = RevocationStore::new(Some(blocker.join("state.json")));
        store.revoke("sid", now_unix().saturating_add(60));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            std::fs::create_dir(&locked).unwrap();
            let mut permissions = std::fs::metadata(&locked).unwrap().permissions();
            permissions.set_mode(0o500);
            std::fs::set_permissions(&locked, permissions).unwrap();
            let store = RevocationStore::new(Some(locked.join("state.json")));
            store.revoke("sid", now_unix().saturating_add(60));
            let mut permissions = std::fs::metadata(&locked).unwrap().permissions();
            permissions.set_mode(0o700);
            std::fs::set_permissions(&locked, permissions).unwrap();
        }

        let as_directory = dir.path().join("state.json");
        std::fs::create_dir(&as_directory).unwrap();
        std::fs::write(as_directory.join("child"), b"x").unwrap();
        let store = RevocationStore::new(Some(as_directory));
        store.revoke("sid", now_unix().saturating_add(60));
    }

    #[test]
    fn a_failed_file_lock_is_logged_and_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(Some(dir.path().join("revoked.json")));
        FAIL_LOCK.with(|flag| flag.set(true));
        store.revoke("sid", now_unix().saturating_add(60));
        FAIL_LOCK.with(|flag| flag.set(false));
        assert!(store.contains("sid", now_unix()));
    }

    #[test]
    fn capping_keeps_active_lockouts_and_prunes_quiet_entries() {
        let policy = RatePolicy {
            max_failures: 1,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let now = now_unix();
        let limiter = RateLimiter::new(None, policy);
        limiter.entries.insert(
            "ip:locked".to_string(),
            RateEntry {
                failures: Vec::new(),
                locked_until: Some(now.saturating_add(60)),
            },
        );
        for index in 0..10_001 {
            limiter.entries.insert(
                format!("ip:10.0.0.{index}"),
                RateEntry {
                    failures: vec![now],
                    locked_until: None,
                },
            );
        }
        limiter.cap_local(now);
        assert!(limiter.entries.contains_key("ip:locked"));

        let mut state = HashMap::from([(
            "ip:locked".to_string(),
            RateEntry {
                failures: Vec::new(),
                locked_until: Some(now.saturating_add(60)),
            },
        )]);
        for index in 0..10_001 {
            state.insert(
                format!("ip:10.0.0.{index}"),
                RateEntry {
                    failures: vec![now],
                    locked_until: None,
                },
            );
        }
        prune_rate_state(&mut state, now, policy);
        assert!(state.contains_key("ip:locked"));
        assert!(state.len() <= MAX_RATE_ENTRIES);
    }

    struct Unserializable;

    impl serde::Serialize for Unserializable {
        fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("nope"))
        }
    }

    #[test]
    fn write_state_reports_serialization_and_io_failures() {
        let dir = tempfile::tempdir().unwrap();
        assert!(write_state(&dir.path().join("state.json"), &Unserializable).is_err());
        assert!(write_state(Path::new("/"), &Unserializable).is_err());
        FAIL_WRITE.with(|flag| flag.set(true));
        let error = write_state(
            &dir.path().join("state.json"),
            &HashMap::from([("a".to_string(), 1_u64)]),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        FAIL_WRITE.with(|flag| flag.set(false));
        FAIL_SYNC.with(|flag| flag.set(true));
        assert!(
            write_state(
                &dir.path().join("state.json"),
                &HashMap::from([("a".to_string(), 1_u64)])
            )
            .is_err()
        );
        FAIL_SYNC.with(|flag| flag.set(false));
        assert!(write_state(Path::new("/"), &HashMap::from([("a".to_string(), 1_u64)])).is_err());
        update_shared::<HashMap<String, u64>>(Path::new("/"), no_op);
    }

    #[cfg(unix)]
    #[test]
    fn shared_state_updates_do_not_chmod_parent_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("shared-parent");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = RevocationStore::new(Some(parent.join("revoked.json")));
        store.revoke_user("alice", now_unix() + 60);
        let mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn revocation_clear_and_local_rate_fallback_survive_shared_state() {
        let dir = tempfile::tempdir().unwrap();
        let rev_path = dir.path().join("revoked.json");
        let first = RevocationStore::new(Some(rev_path.clone()));
        let second = RevocationStore::new(Some(rev_path));
        first.revoke_user("alice", now_unix() + 60);
        assert!(first.contains_user("alice", now_unix()));
        assert!(second.contains_user("alice", now_unix()));
        // Clearing on worker 2 propagates to worker 1.
        second.remove_user("alice");
        assert!(!first.contains_user("alice", now_unix()));

        // Local lockout fallback still blocks even when shared file exists and disk write fails.
        let rate_path = dir.path().join("rate.json");
        let policy = RatePolicy {
            max_failures: 1,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = RateLimiter::new(Some(rate_path), policy);
        limiter.record_failure("10.0.0.1", "bob");
        assert!(limiter.check("10.0.0.1", "bob").is_err());
        limiter.record_success("10.0.0.1", "bob");
        FAIL_LOCK.with(|flag| flag.set(true));
        limiter.record_failure("10.0.0.2", "carol");
        FAIL_LOCK.with(|flag| flag.set(false));
        assert!(limiter.check("10.0.0.2", "carol").is_err());
    }

    #[test]
    fn python_shared_revocation_and_rate_files_interoperate() {
        let dir = tempfile::tempdir().unwrap();
        let future = now_unix() + 120;

        // Python revocation_path writes float timestamps; Rust preserves and reads them.
        let rev_path = dir.path().join("revoked.json");
        std::fs::write(
            &rev_path,
            format!("{{\"user:alice\": {future}.75, \"legacy-token\": {future}.25}}"),
        )
        .unwrap();
        let store = RevocationStore::new(Some(rev_path.clone()));
        assert!(store.contains_user("alice", now_unix()));
        assert!(store.contains("legacy-token", now_unix()));
        store.revoke_user("bob", future);
        assert!(store.contains_user("alice", now_unix()));
        assert!(store.contains_user("bob", now_unix()));

        // Negative or invalid revocation timestamps are treated as corrupt (not panicking).
        let bad_rev = dir.path().join("bad-revoked.json");
        std::fs::write(&bad_rev, "{\"user:alice\": -1.0}").unwrap();
        assert!(read_shared::<RevocationMap>(&bad_rev).is_none());

        // Python rate_limit_state_path 4-field float format is loaded and emitted.
        let rate_path = dir.path().join("rate.json");
        std::fs::write(
            &rate_path,
            format!(
                "{{\"failures\": {{\"1.2.3.4\": [{future}.2]}}, \"lockouts\": {{\"1.2.3.4\": {future}.8}}, \"user_failures\": {{\"alice\": [{future}.1]}}, \"user_lockouts\": {{\"alice\": {future}.9}}}}"
            ),
        )
        .unwrap();
        let policy = RatePolicy {
            max_failures: 2,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = RateLimiter::new(Some(rate_path.clone()), policy);
        assert!(limiter.check("1.2.3.4", "other").is_err());
        assert!(limiter.check("9.9.9.9", "alice").is_err());
        assert!(limiter.check("9.9.9.9", "other").is_ok());

        // Rust writes Python 4-field schema while dropping non-ip/non-user keys.
        let mut mixed = SharedRateState::default();
        mixed.0.insert(
            "ip:5.6.7.8".to_string(),
            RateEntry {
                failures: vec![future],
                locked_until: None,
            },
        );
        mixed.0.insert(
            "user:carol".to_string(),
            RateEntry {
                failures: Vec::new(),
                locked_until: Some(future),
            },
        );
        mixed
            .0
            .insert("other:ignored".to_string(), RateEntry::default());
        let encoded = serde_json::to_value(&mixed).unwrap();
        assert!(encoded.get("failures").is_some());
        assert!(encoded.get("user_lockouts").is_some());
        let decoded: SharedRateState = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.0["ip:5.6.7.8"].failures, vec![future]);
        assert_eq!(decoded.0["user:carol"].locked_until, Some(future));

        // Non-numeric float values inside lockouts/failures are skipped cleanly.
        let weird = serde_json::json!({
            "failures": {"1.1.1.1": ["bad"]},
            "lockouts": {"1.1.1.1": -5},
            "user_failures": {"dave": ["bad"]},
            "user_lockouts": {"dave": -5}
        });
        let weird_decoded: SharedRateState = serde_json::from_value(weird).unwrap();
        assert!(weird_decoded.0["ip:1.1.1.1"].failures.is_empty());
        assert!(weird_decoded.0["ip:1.1.1.1"].locked_until.is_none());
    }
}
