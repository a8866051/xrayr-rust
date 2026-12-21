use xrayr_rs::{config::Config, panel::Client};
fn run() -> Result<(), &'static str> {
    let mut args = std::env::args().skip(1);
    let mut args = args.by_ref().peekable();
    let mode = match args.peek().map(String::as_str) {
        Some("check" | "snapshot" | "run") => args.next().unwrap(),
        _ => "run".to_owned(),
    };
    let path = match args.next().as_deref() {
        Some("--config" | "-config" | "-c") => args.next().ok_or("missing path")?,
        None => "/etc/XrayR/config.yml".into(),
        _ => return Err("invalid arguments"),
    };
    if args.next().is_some() {
        return Err("invalid arguments");
    }
    let cfg: Config =
        serde_yaml::from_slice(&std::fs::read(path).map_err(|_| "cannot read config")?)
            .map_err(|_| "invalid YAML or unsupported fields")?;
    if cfg.nodes.is_empty() {
        return Err("no nodes");
    }
    for n in &cfg.nodes {
        n.check()?
    }
    if mode == "run" {
        use std::sync::{Arc, atomic::AtomicBool};
        let shutdown = Arc::new(AtomicBool::new(false));
        for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            signal_hook::flag::register(sig, shutdown.clone())
                .map_err(|_| "signal registration failed")?;
        }
        if cfg.nodes.len() != 1 {
            return Err("only single-node configuration supported");
        }
        return xrayr_rs::node::run(
            Arc::new(cfg.nodes.into_iter().next().unwrap()),
            cfg.connection,
            shutdown,
        );
    }
    for n in &cfg.nodes {
        println!("SSPanel node {} basic profile OK", n.api_config.id);
        if mode == "snapshot" {
            let mut c = Client::new(&n.api_config);
            let port = c.port()?;
            c.refresh()?;
            println!("port {port} active users {}", c.users.len());
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
