//! Legacy SSPanel node heartbeat. CPU counters come from Linux procfs.
use std::fs::read_to_string;
#[derive(Default)]
pub struct Status {
    last: Option<(u64, u64)>,
}
impl Status {
    pub fn sample(&mut self) -> Option<serde_json::Value> {
        let cpu = read_to_string("/proc/stat").ok()?;
        let counters: Vec<u64> = cpu
            .lines()
            .next()?
            .split_whitespace()
            .skip(1)
            .take(8)
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        let total = counters.iter().sum::<u64>();
        let idle = counters.get(3)? + counters.get(4)?;
        let (prev, free) = self.last.replace((total, idle)).unwrap_or_default();
        let ratio = |free: u64, total: u64| 1.0 - (free as f64 / total.max(1) as f64).clamp(0., 1.);
        let cpu = ratio(idle.saturating_sub(free), total.saturating_sub(prev));
        let mem = read_to_string("/proc/meminfo").ok()?;
        let field = |key: &str| {
            mem.lines()
                .find_map(|s| s.strip_prefix(key))?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        };
        let memory = ratio(field("MemAvailable:")?, field("MemTotal:")?);
        let stat = rustix::fs::statvfs("/").ok()?;
        let disk = ratio(stat.f_bfree as u64, stat.f_blocks as u64);
        let uptime = read_to_string("/proc/uptime")
            .ok()?
            .split('.')
            .next()?
            .parse::<u64>()
            .ok()?;
        Some(
            serde_json::json!({"uptime":uptime.to_string(),"load":format!("{cpu:.2} {memory:.2} {disk:.2}")}),
        )
    }
}
