use crate::{
    config::{Connection, Node},
    panel::{Client, Result},
    session,
    sync::PanelSync,
};
use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub fn run(node: Arc<Node>, limits: Connection, shutdown: Arc<AtomicBool>) -> Result<()> {
    let ctrl = &node.controller_config;
    if ctrl.interval == 0 || limits.handshake == 0 || limits.conn_idle == 0 {
        return Err("zero timeout");
    }
    let logger = Client::new(&node.api_config);
    logger.log(format_args!(
        "XrayR Rust {} {}",
        env!("CARGO_PKG_VERSION"),
        if node.api_config.node_type == "Trojan" {
            "Trojan + WS"
        } else {
            "VLESS + REALITY + Vision"
        }
    ));
    let (port, _, mut route) = logger.node_info()?;
    let mut panel = PanelSync::start(&node.api_config)?;
    let directory = panel.directory();
    let local = match node
        .api_config
        .rule_list_path
        .as_deref()
        .filter(|p| !p.is_empty())
    {
        None => String::new(),
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            Err(_) => return Err("cannot read rule list"),
        },
    };
    let rules = directory.1.clone();
    rules.update(&local, serde_json::json!([]))?;
    let disabled = node.api_config.disable_get_rule;
    let refresh = move |client: &Client<'_>| {
        if !disabled {
            match client
                .rules()
                .and_then(|remote| rules.update(&local, remote))
            {
                Ok(()) => {}
                Err(err) => eprintln!("retaining current rules: {err}"),
            }
        }
        if let Err(err) = rules.flush(client) {
            eprintln!("rule report: {err}")
        }
    };
    refresh(&Client::new(&node.api_config));
    let mut listener = TcpListener::bind((ctrl.listen, port)).map_err(|_| "bind failed")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "nonblocking listener failed")?;
    let sessions = Arc::new(Mutex::new(HashMap::<u64, TcpStream>::new()));
    let (stop, rx) = mpsc::channel();
    let period = Duration::from_secs(ctrl.interval);
    thread::scope(|scope| {
        let (ports, changes) = mpsc::channel();
        let reporter = scope.spawn(move || {
            let mut status = crate::status::Status::default();
            panel.run_with(period, rx, |client| {
                if let Ok((next, legacy, next_route)) = client.node_info() {
                    if legacy {
                        if let Some(body) = status.sample() {
                            if let Err(err) = client.heartbeat(body) {
                                client.log(format_args!("Heartbeat failed: {err}"))
                            }
                        }
                    }
                    let _ = ports.send((next, next_route));
                } else {
                    client.log(format_args!(
                        "Node refresh failed, keeping current listener"
                    ));
                }
                refresh(client);
            })
        });
        println!("{port}");
        logger.log(format_args!("Listening on port {port}"));
        for task in ["node", "user"] {
            logger.log(format_args!(
                "Start {task} monitor periodic task ({}s)",
                period.as_secs()
            ));
        }
        let mut bound = port;
        let mut serial = 0u64;
        let mut status = Ok(());
        while !shutdown.load(Ordering::Acquire) {
            if let Ok((next, next_route)) = changes.try_recv() {
                if next != bound {
                    match TcpListener::bind((ctrl.listen, next)).and_then(|s| {
                        s.set_nonblocking(true)?;
                        Ok(s)
                    }) {
                        Ok(new) => {
                            listener = new;
                            logger.log(format_args!("Changed listening port {bound} -> {next}"));
                            bound = next;
                        }
                        Err(_) => logger.log(format_args!(
                            "Cannot bind port {next}, keeping port {bound}"
                        )),
                    }
                }
                if next == bound {
                    route = next_route;
                }
            }
            let (s, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    use rustix::event::{PollFd, PollFlags, Timespec, poll};
                    let mut fds = [PollFd::new(&listener, PollFlags::IN)];
                    let _ = poll(
                        &mut fds,
                        Some(&Timespec {
                            tv_sec: 0,
                            tv_nsec: 200000000,
                        }),
                    );
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    status = Err("accept failed");
                    break;
                }
            };
            serial = serial.wrapping_add(1);
            let Ok(handle) = s.try_clone() else { continue };
            {
                let mut active = sessions.lock().unwrap();
                if active.len() >= 1024 {
                    continue;
                }
                active.insert(serial, handle);
            }
            let active = sessions.clone();
            let users = directory.clone();
            let n = node.clone();
            let ws = route.clone();
            if thread::Builder::new()
                .spawn(move || {
                    struct Guard(u64, Arc<Mutex<HashMap<u64, TcpStream>>>);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            self.1.lock().unwrap().remove(&self.0);
                        }
                    }
                    let _guard = Guard(serial, active);
                    let result = if let Some(route) = ws {
                        crate::trojan::serve(
                            s,
                            route,
                            &users,
                            limits,
                            n.controller_config.listen.is_loopback(),
                        )
                    } else {
                        session::serve(s, &n.controller_config, &users, None, limits)
                    };
                    if n.controller_config.listen.is_loopback() {
                        eprintln!("session {result:?}");
                    }
                })
                .is_err()
            {
                sessions.lock().unwrap().remove(&serial);
            }
        }
        drop(listener);
        let deadline = Instant::now() + Duration::from_secs(5);
        for stream in sessions.lock().unwrap().values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        while !sessions.lock().unwrap().is_empty() {
            if Instant::now() >= deadline {
                status = Err("shutdown timeout");
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = stop.send(());
        reporter.join().map_err(|_| "reporter stopped")??;
        status
    })
}
