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
    let port = Client::new(&node.api_config).port()?;
    let mut panel = PanelSync::start(&node.api_config)?;
    let directory = panel.directory();
    let listener = TcpListener::bind((ctrl.listen, port)).map_err(|_| "bind failed")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "nonblocking listener failed")?;
    let sessions = Arc::new(Mutex::new(HashMap::<u64, TcpStream>::new()));
    let (stop, rx) = mpsc::channel();
    let period = Duration::from_secs(ctrl.interval);
    thread::scope(|scope| {
        let reporter = scope.spawn(move || panel.run(period, rx));
        println!("{port}");
        let mut serial = 0u64;
        let mut status = Ok(());
        while !shutdown.load(Ordering::Acquire) {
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
            if thread::Builder::new()
                .spawn(move || {
                    struct Guard(u64, Arc<Mutex<HashMap<u64, TcpStream>>>);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            self.1.lock().unwrap().remove(&self.0);
                        }
                    }
                    let _guard = Guard(serial, active);
                    let result = session::serve(s, &n.controller_config, &users, None, limits);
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
