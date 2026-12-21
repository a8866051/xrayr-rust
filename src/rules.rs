use crate::panel::{Client, Result};
use regex::Regex;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, RwLock},
};
#[derive(Default, Clone)]
pub struct Rules {
    patterns: Arc<RwLock<Vec<(i64, Regex)>>>,
    hits: Arc<Mutex<HashSet<(i64, i64)>>>,
}
impl Rules {
    pub fn update(&self, local: &str, remote: serde_json::Value) -> Result<()> {
        let mut next = Vec::new();
        for line in local.lines() {
            next.push((-1, Regex::new(line).map_err(|_| "invalid local rule")?));
        }
        for row in remote.as_array().ok_or("invalid panel rules")? {
            let id = row["id"].as_i64().ok_or("invalid rule ID")?;
            let pattern = row["regex"].as_str().ok_or("invalid rule")?;
            next.push((
                id,
                Regex::new(pattern).map_err(|_| "invalid panel pattern")?,
            ));
        }
        *self.patterns.write().map_err(|_| "rules unavailable")? = next;
        Ok(())
    }
    pub fn check(&self, uid: i64, proto: &str, host: &str, port: u16) -> std::io::Result<()> {
        let list = self
            .patterns
            .read()
            .map_err(|_| std::io::ErrorKind::PermissionDenied)?;
        if list.is_empty() {
            return Ok(());
        }
        let address = if host.contains(':') {
            format!("{proto}:[{host}]:{port}")
        } else {
            format!("{proto}:{host}:{port}")
        };
        if let Some((id, _)) = list.iter().find(|(_, re)| re.is_match(&address)) {
            if *id != -1 {
                self.hits.lock().unwrap().insert((uid, *id));
            }
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub fn flush(&self, client: &Client<'_>) -> Result<()> {
        let rows = std::mem::take(&mut *self.hits.lock().unwrap());
        if !rows.is_empty() {
            if let Err(e) = client.detect(&rows) {
                self.hits.lock().unwrap().extend(rows);
                return Err(e);
            }
        }
        Ok(())
    }
}
#[test]
fn atomic_rule_update() {
    let rules = Rules::default();
    rules
        .update(
            "^tcp:local:",
            serde_json::json!([{"id":4,"regex":"^udp:foo:"}]),
        )
        .unwrap();
    assert!(
        rules
            .update("", serde_json::json!([{"id":1,"regex":"["}]))
            .is_err()
    );
    assert!(rules.check(1, "tcp", "local", 80).is_err());
    for _ in 0..2 {
        assert!(rules.check(1, "udp", "foo", 53).is_err());
    }
    assert!(rules.check(1, "tcp", "foo", 443).is_ok());
    assert_eq!(*rules.hits.lock().unwrap(), HashSet::from([(1, 4)]));
}
