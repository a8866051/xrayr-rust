use crate::config::Api;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};
use uuid::Uuid;
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct User {
    pub id: i64,
    pub uuid: String,
    pub node_speedlimit: f64,
    pub node_iplimit: i64,
    pub alive_ip: i64,
}
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Account {
    pub auth: Option<[u8; 56]>,
    pub uid: i64,
    pub devices: i64,
    pub bytes_sec: u64,
}
pub type Users = HashMap<Uuid, Account>;
pub type Result<T> = std::result::Result<T, &'static str>;
pub fn snapshot(a: &Api, rows: Vec<User>, online: &HashMap<i64, i64>) -> Result<Users> {
    let mut users = Users::with_capacity(rows.len());
    for u in rows {
        let mut n = if a.device_limit > 0 {
            a.device_limit
        } else {
            u.node_iplimit
        };
        if n > 0 && u.alive_ip > 0 {
            let last = *online.get(&u.id).unwrap_or(&0);
            n = (n - u.alive_ip)
                .checked_add(last)
                .ok_or("device overflow")?;
            if n <= 0 {
                if last <= 0 {
                    continue;
                }
                n = last
            }
        }
        let rate = if a.speed_limit > 0.0 {
            a.speed_limit
        } else {
            u.node_speedlimit
        };
        if !rate.is_finite() || rate < 0.0 {
            return Err("invalid speed");
        }
        let auth = if a.node_type == "Trojan" {
            if u.uuid.is_empty() {
                return Err("empty Trojan credential");
            }
            use sha2::{Digest, Sha224};
            let text = format!("{:x}", Sha224::digest(u.uuid.as_bytes()));
            Some(<[u8; 56]>::try_from(text.as_bytes()).unwrap())
        } else {
            None
        };
        let id = if auth.is_some() {
            Uuid::from_u128(u.id as u128)
        } else {
            Uuid::parse_str(&u.uuid).map_err(|_| "invalid uuid")?
        };
        if users
            .insert(
                id,
                Account {
                    uid: u.id,
                    auth,
                    devices: n,
                    bytes_sec: (rate * 1e6 / 8.) as u64,
                },
            )
            .is_some()
        {
            return Err("duplicate uuid");
        }
    }
    Ok(users)
}
#[derive(Deserialize)]
struct Reply<T> {
    ret: u32,
    data: T,
}
pub struct Client<'a> {
    a: &'a Api,
    http: ureq::Agent,
    tags: HashMap<String, String>,
    pub users: Users,
    pub online: HashMap<i64, i64>,
}
impl<'a> Client<'a> {
    pub(crate) fn log(&self, message: std::fmt::Arguments<'_>) {
        let now = time::OffsetDateTime::now_utc();
        eprintln!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02} UTC [SSPanel] {}(ID={}) {}",
            now.year(),
            now.month() as u8,
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
            self.a.node_type,
            self.a.id,
            message
        );
    }
    pub fn new(a: &'a Api) -> Self {
        let http = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(if a.timeout == 0 {
                5
            } else {
                a.timeout
            })))
            .build()
            .new_agent();
        Self {
            a,
            http,
            tags: HashMap::new(),
            users: Users::new(),
            online: HashMap::new(),
        }
    }
    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<(T, String)>> {
        let a = self.a;
        let mut req = self
            .http
            .get(format!(
                "{}/mod_mu/{path}",
                a.api_host.trim_end_matches('/')
            ))
            .query("key", &a.api_key)
            .query("muKey", &a.api_key);
        if path == "users" {
            req = req.query("node_id", a.id.to_string())
        }
        if let Some(tag) = self.tags.get(path) {
            req = req.header("If-None-Match", tag)
        }
        let mut r = req.call().map_err(|_| "panel GET failed")?;
        if r.status() == 304 && self.tags.contains_key(path) {
            return Ok(None);
        }
        if !r.status().is_success() {
            return Err("unexpected HTTP status");
        }
        let tag = r
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let reply: Reply<T> = r
            .body_mut()
            .with_config()
            .limit(128 * 1024 * 1024)
            .read_json()
            .map_err(|_| "bad panel response")?;
        if reply.ret != 1 {
            return Err("panel rejected request");
        }
        Ok(Some((reply.data, tag)))
    }
    pub fn refresh(&mut self) -> Result<(usize, usize)> {
        let Some((rows, tag)) = self.get::<Vec<User>>("users")? else {
            return Ok((0, 0));
        };
        let next = snapshot(self.a, rows, &self.online)?;
        let mut passwords = std::collections::HashSet::new();
        if next
            .values()
            .filter_map(|a| a.auth)
            .any(|key| !passwords.insert(key))
        {
            return Err("duplicate Trojan password");
        }
        let mut ids = std::collections::HashSet::new();
        if next.values().any(|a| !ids.insert(a.uid)) {
            return Err("duplicate UID");
        }
        let delta = |x: &Users, y: &Users| {
            x.iter()
                .filter(|(id, user)| y.get(id) != Some(user))
                .count()
        };
        let d = (delta(&self.users, &next), delta(&next, &self.users));
        self.users = next;
        if d.0 > 0 {
            self.log(format_args!("Deleted {} users", d.0));
        }
        if d.1 > 0 {
            self.log(format_args!("Added {} new users", d.1));
        }
        self.online.clear();
        self.tags.remove("users");
        if !tag.is_empty() {
            self.tags.insert("users".into(), tag);
        }
        Ok(d)
    }
    pub fn port(&self) -> Result<u16> {
        self.node_info().map(|(port, _, _)| port)
    }
    pub(crate) fn node_info(&self) -> Result<(u16, bool, Option<crate::trojan::Route>)> {
        let (v, _) = self
            .get::<Value>(&format!("nodes/{}/info", self.a.id))?
            .ok_or("missing node")?;
        let mut ver = v["version"]
            .as_str()
            .unwrap_or("")
            .split('.')
            .map(|s| s.parse::<u32>().unwrap_or(0));
        let version = (ver.next().unwrap_or(0), ver.next().unwrap_or(0));
        let legacy = self.a.disable_custom_config || version < (2021, 11);
        if self.a.node_type == "Trojan" {
            let c = &v["custom_config"];
            let port = c["offset_port_node"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
                .or_else(|| c["offset_port_node"].as_u64()?.try_into().ok())
                .filter(|p| *p > 0)
                .ok_or("invalid Trojan port")?;
            return Ok((
                port,
                version < (2023, 2),
                Some(crate::trojan::Route::parse(c)?),
            ));
        }
        let p = if legacy {
            v["server"].as_str().and_then(|s| s.split(';').nth(1))
        } else {
            v["custom_config"]["offset_port_node"].as_str()
        };
        p.and_then(|s| s.parse().ok())
            .filter(|p| *p != 0)
            .map(|p| (p, version < (2023, 2), None))
            .ok_or("invalid node port")
    }
    pub fn rules(&self) -> Result<Value> {
        Ok(self
            .get::<Value>("func/detect_rules")?
            .ok_or("missing rules")?
            .0)
    }
    fn post(&self, path: &str, body: Value) -> Result<()> {
        self.send(&format!("users/{path}"), body, true)
    }
    pub fn heartbeat(&self, body: Value) -> Result<()> {
        self.send(&format!("nodes/{}/info", self.a.id), body, false)
    }
    fn send(&self, path: &str, body: Value, user: bool) -> Result<()> {
        let a = self.a;
        let mut request = self
            .http
            .post(format!(
                "{}/mod_mu/{path}",
                a.api_host.trim_end_matches('/')
            ))
            .query("key", &a.api_key)
            .query("muKey", &a.api_key);
        if user {
            request = request.query("node_id", a.id.to_string());
        }
        let mut r = request.send_json(body).map_err(|_| "panel POST failed")?;
        if !r.status().is_success()
            || r.body_mut()
                .read_json::<Value>()
                .map_err(|_| "bad acknowledgement")?["ret"]
                != 1
        {
            return Err("report rejected");
        }
        Ok(())
    }
    pub fn detect(&self, rows: &std::collections::HashSet<(i64, i64)>) -> Result<()> {
        self.post("detectlog",json!({"data":rows.iter().map(|(uid,id)|json!({"user_id":uid,"list_id":id})).collect::<Vec<_>>()}))?;
        self.log(format_args!("Report {} illegal behaviors", rows.len()));
        Ok(())
    }
    pub fn traffic(&self, rows: &[(i64, u64, u64)]) -> Result<()> {
        self.post("traffic",json!({"data":rows.iter().map(|(id,u,d)|json!({"user_id":id,"u":u,"d":d})).collect::<Vec<_>>()}))?;
        self.log(format_args!("Report {} traffic records", rows.len()));
        Ok(())
    }
    pub fn alive(&mut self, rows: &[(i64, std::net::IpAddr)]) -> Result<()> {
        self.post("aliveip",json!({"data":rows.iter().map(|(id,ip)|json!({"user_id":id,"ip":ip})).collect::<Vec<_>>()}))?;
        self.online.clear();
        for (id, _) in rows {
            *self.online.entry(*id).or_default() += 1
        }
        self.log(format_args!(
            "Report {} online users ({} IP records)",
            self.online.len(),
            rows.len()
        ));
        Ok(())
    }
}
