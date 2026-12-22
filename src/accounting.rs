//! Shared by connections of one account. A single reporter holds the mutable Ledger.
use crate::panel::{Account, Client, Result, Users};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
#[derive(Default)]
struct State {
    ips: HashSet<IpAddr>,
    live: HashMap<IpAddr, usize>,
    rate: u64,
    tokens: f64,
    last: Option<Instant>,
}
#[derive(Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
    state: Mutex<State>,
}
impl Meter {
    pub fn record(&self, up: u64, down: u64) {
        self.up.fetch_add(up, Relaxed);
        self.down.fetch_add(down, Relaxed);
    }
    pub fn pending(&self) -> (u64, u64) {
        (self.up.load(Relaxed), self.down.load(Relaxed))
    }
    // Reserve before forwarding. Caller must wait outside the lock.
    pub fn reserve(&self, bytes: u32, now: Instant) -> Result<Duration> {
        let mut s = self.state.lock().map_err(|_| "meter unavailable")?;
        Self::reserve_locked(&mut s, bytes, now)
    }
    pub fn reserve_live(&self, bytes: u32) -> Result<Duration> {
        let mut s = self.state.lock().map_err(|_| "meter unavailable")?;
        Self::reserve_locked(&mut s, bytes, Instant::now())
    }
    fn reserve_locked(s: &mut State, bytes: u32, now: Instant) -> Result<Duration> {
        if s.rate == 0 {
            return Ok(Duration::ZERO);
        }
        let rate = s.rate as f64;
        if let Some(t) = s.last {
            if now < t {
                return Err("clock regressed");
            }
            s.tokens = (s.tokens + now.duration_since(t).as_secs_f64() * rate).min(rate);
        }
        let remaining = s.tokens - f64::from(bytes);
        let delay = Duration::try_from_secs_f64((-remaining / rate).max(0.))
            .map_err(|_| "invalid delay")?;
        if delay > Duration::from_secs(60) {
            return Err("rate queue full");
        }
        s.tokens = remaining;
        s.last = Some(now);
        Ok(delay)
    }
}

pub struct SessionMeter {
    pub uid: i64,
    meter: Arc<Meter>,
    ip: IpAddr,
}
impl std::ops::Deref for SessionMeter {
    type Target = Meter;
    fn deref(&self) -> &Meter {
        &self.meter
    }
}
impl Drop for SessionMeter {
    fn drop(&mut self) {
        if let Ok(mut state) = self.meter.state.lock() {
            if let Some(count) = state.live.get_mut(&self.ip) {
                *count -= 1;
                if *count == 0 {
                    state.live.remove(&self.ip);
                }
            }
        }
    }
}
#[derive(Default)]
struct Entries {
    users: HashMap<Uuid, (Account, Arc<Meter>)>,
    trojan: HashMap<[u8; 56], Uuid>,
}
#[derive(Default, Clone)]
pub struct Directory(
    Arc<RwLock<Entries>>,
    pub crate::rules::Rules,
    pub(crate) crate::replay::Replay,
);
impl Directory {
    pub fn contains(&self, id: &Uuid) -> bool {
        self.0.read().is_ok_and(|map| map.users.contains_key(id))
    }
    pub fn admit(&self, id: &Uuid, ip: IpAddr) -> Result<SessionMeter> {
        let map = self.0.read().map_err(|_| "directory unavailable")?;
        Self::admit_locked(&map, id, ip)
    }
    pub(crate) fn trojan(&self, key: &[u8; 56], ip: IpAddr) -> Result<SessionMeter> {
        let map = self.0.read().map_err(|_| "directory unavailable")?;
        Self::admit_locked(&map, map.trojan.get(key).ok_or("unknown user")?, ip)
    }
    fn admit_locked(map: &Entries, id: &Uuid, ip: IpAddr) -> Result<SessionMeter> {
        let (a, m) = map.users.get(id).ok_or("unknown user")?;
        let mut s = m.state.lock().map_err(|_| "meter unavailable")?;
        if a.devices > 0 && s.live.len() >= a.devices as usize && !s.live.contains_key(&ip) {
            return Err("device limit");
        }
        *s.live.entry(ip).or_default() += 1;
        s.ips.insert(ip);
        Ok(SessionMeter {
            uid: a.uid,
            meter: m.clone(),
            ip,
        })
    }
}
#[derive(Default)]
pub struct Ledger {
    directory: Directory,
    by_uid: HashMap<i64, Arc<Meter>>,
}
impl std::ops::Deref for Ledger {
    type Target = Directory;
    fn deref(&self) -> &Directory {
        &self.directory
    }
}
impl Ledger {
    pub fn directory(&self) -> Directory {
        self.directory.clone()
    }
    pub fn apply(&mut self, users: &Users) -> Result<()> {
        let mut ids = HashSet::new();
        if users.values().any(|a| !ids.insert(a.uid)) {
            return Err("duplicate UID");
        }
        let mut trojan = HashMap::new();
        for (id, a) in users {
            if let Some(key) = a.auth {
                if trojan.insert(key, *id).is_some() {
                    return Err("duplicate Trojan password");
                }
            }
        }
        let mut next = HashMap::with_capacity(users.len());
        for (id, a) in users {
            let m = self.by_uid.entry(a.uid).or_default().clone();
            {
                let mut s = m.state.lock().map_err(|_| "meter unavailable")?;
                if s.rate != a.bytes_sec {
                    s.rate = a.bytes_sec;
                    s.tokens = s.rate as f64;
                    s.last = None
                }
            }
            next.insert(*id, (a.clone(), m));
        }
        *self
            .directory
            .0
            .write()
            .map_err(|_| "directory unavailable")? = Entries {
            users: next,
            trojan,
        };
        Ok(())
    }
    pub fn flush(&mut self, c: &mut Client) -> Result<()> {
        self.flush_traffic(|rows| c.traffic(rows))?;
        let mut rows = Vec::new();
        for (&uid, m) in &self.by_uid {
            let mut s = m.state.lock().map_err(|_| "meter unavailable")?;
            let mut seen = std::mem::take(&mut s.ips);
            seen.extend(s.live.keys().copied());
            rows.extend(seen.into_iter().map(|ip| (uid, ip)));
        }
        if !rows.is_empty() {
            if let Err(e) = c.alive(&rows) {
                for (uid, ip) in rows {
                    self.by_uid[&uid]
                        .state
                        .lock()
                        .map_err(|_| "meter unavailable")?
                        .ips
                        .insert(ip);
                }
                return Err(e);
            }
        }
        self.by_uid
            .retain(|_, m| Arc::strong_count(m) > 1 || m.pending() != (0, 0));
        Ok(())
    }
    pub fn flush_traffic(
        &mut self,
        send: impl FnOnce(&[(i64, u64, u64)]) -> Result<()>,
    ) -> Result<()> {
        let rows: Vec<_> = self
            .by_uid
            .iter()
            .filter_map(|(&uid, m)| {
                let (u, d) = m.pending();
                (u != 0 || d != 0).then_some((uid, u, d))
            })
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        send(&rows)?;
        for (uid, u, d) in rows {
            let m = &self.by_uid[&uid];
            m.up.fetch_sub(u, Relaxed);
            m.down.fetch_sub(d, Relaxed);
        }
        Ok(())
    }
}
