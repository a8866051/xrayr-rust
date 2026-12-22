use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
#[derive(Deserialize)]
pub struct Config {
    #[serde(rename = "ConnectionConfig", default)]
    pub connection: Connection,
    #[serde(rename = "Nodes")]
    pub nodes: Vec<Node>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Node {
    pub panel_type: String,
    pub api_config: Api,
    pub controller_config: Controller,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Api {
    #[serde(default)]
    pub rule_list_path: Option<String>,
    #[serde(default)]
    pub disable_get_rule: bool,
    pub api_host: String,
    pub api_key: String,
    #[serde(rename = "NodeID")]
    pub id: u32,
    pub node_type: String,
    pub enable_vless: bool,
    pub vless_flow: String,
    #[serde(default)]
    pub timeout: u64,
    #[serde(default)]
    pub device_limit: i64,
    #[serde(default)]
    pub speed_limit: f64,
    #[serde(default)]
    pub disable_custom_config: bool,
}
#[derive(Deserialize)]
pub struct Controller {
    #[serde(rename = "ListenIP", default = "listen")]
    pub listen: std::net::IpAddr,
    #[serde(rename = "EnableREALITY")]
    pub enabled: bool,
    #[serde(rename = "REALITYConfigs", default)]
    pub reality: Reality,
    #[serde(rename = "CertConfig")]
    pub cert: Option<Cert>,
    #[serde(rename = "EnableProxyProtocol", default)]
    pub proxy: bool,
    #[serde(rename = "UpdatePeriodic", default = "default_period")]
    pub interval: u64,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Cert {
    pub cert_mode: String,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Reality {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
    pub min_client_ver: Option<String>,
    pub max_client_ver: Option<String>,
    #[serde(default)]
    pub max_time_diff: u64,
}
pub fn version(s: &str) -> Option<[u8; 3]> {
    let mut v = [0; 3];
    if !s.is_empty() {
        for (i, n) in s.split('.').enumerate() {
            *v.get_mut(i)? = n.parse().ok()?
        }
    }
    Some(v)
}
pub fn sid(s: &str) -> Option<[u8; 8]> {
    if s.len() > 16 || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    let mut b = [0; 8];
    for i in 0..s.len() / 2 {
        b[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?
    }
    Some(b)
}
impl Node {
    pub fn check(&self) -> Result<(), &'static str> {
        let a = &self.api_config;
        let c = &self.controller_config;
        let r = &c.reality;
        if !self.panel_type.eq_ignore_ascii_case("sspanel")
            || (a.node_type != "Trojan"
                && (a.node_type != "V2ray"
                    || !a.enable_vless
                    || a.vless_flow != "xtls-rprx-vision"
                    || !c.enabled))
        {
            return Err("unsupported profile");
        }
        if a.api_key.is_empty()
            || a.id == 0
            || a.api_host.is_empty()
            || a.speed_limit < 0.0
            || !a.speed_limit.is_finite()
        {
            return Err("invalid panel parameters");
        }
        if a.node_type == "Trojan" {
            if c.enabled
                || c.proxy
                || a.enable_vless
                || a.disable_custom_config
                || !c.cert.as_ref().is_some_and(|v| v.cert_mode == "none")
            {
                return Err(
                    "Trojan requires CDN WS, CertMode none, custom_config and no PROXY protocol",
                );
            }
            return Ok(());
        }
        if URL_SAFE_NO_PAD.decode(&r.private_key).map(|v| v.len()).ok() != Some(32)
            || r.server_names.is_empty()
            || r.short_ids.is_empty()
            || r.short_ids.iter().any(|s| sid(s).is_none())
            || r.dest.is_empty()
        {
            return Err("invalid REALITY parameters");
        }
        for v in [&r.min_client_ver, &r.max_client_ver].into_iter().flatten() {
            version(v).ok_or("invalid client version")?;
        }
        Ok(())
    }
}

fn default_period() -> u64 {
    60
}

fn listen() -> std::net::IpAddr {
    std::net::Ipv4Addr::UNSPECIFIED.into()
}
#[derive(Clone, Copy, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Connection {
    pub handshake: u64,
    pub conn_idle: u64,
}
impl Default for Connection {
    fn default() -> Self {
        Self {
            handshake: 4,
            conn_idle: 30,
        }
    }
}
