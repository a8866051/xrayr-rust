use xrayr_rs::{config::Config, session::loopback, sync::PanelSync};
fn main() {
    let mut n = serde_yaml::from_str::<Config>(include_str!("../example.yml"))
        .unwrap()
        .nodes
        .remove(0);
    let mut args = std::env::args().skip(1);
    let target = args.next().unwrap().parse().unwrap();
    let panel = args.next().unwrap();
    let addr: std::net::SocketAddr = panel.strip_prefix("http://").unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    n.api_config.api_host = panel;
    n.check().unwrap();
    let mut panel = PanelSync::start(&n.api_config).unwrap();
    let directory = panel.directory();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    println!("{}", listener.local_addr().unwrap().port());
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        let cfg = &n.controller_config;
        let ledger = &directory;
        let (stop, rx) = std::sync::mpsc::channel();
        let period = std::time::Duration::from_secs(n.controller_config.interval);
        let writer = &mut panel;
        let reporter = scope.spawn(move || writer.run(period, rx));
        for _ in 0..6 {
            let (s, _) = listener.accept().unwrap();
            workers.push(scope.spawn(move || loopback(s, cfg, ledger, target).unwrap()));
        }
        let mut groups = [0; 2];
        for worker in workers {
            let result = worker.join().unwrap();
            eprintln!("session {result}");
            let get_only = std::env::var("TEST_GET").as_deref() == Ok("1");
            match result.as_str() {
                "X25519 up=Continue down=Continue" if get_only => groups[0] += 1,
                "X25519MLKEM768 up=Continue down=Continue" if get_only => groups[1] += 1,
                "X25519 up=Direct down=Direct" => groups[0] += 1,
                "X25519MLKEM768 up=Direct down=Direct" => groups[1] += 1,
                _ => panic!("unexpected session"),
            }
        }
        assert_eq!(groups, [3, 3]);
        stop.send(()).unwrap();
        reporter.join().unwrap().unwrap();
    });
    assert_eq!(panel.tick().unwrap(), (1, 0));
    eprintln!("PASS user removal");
}
