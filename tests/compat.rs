use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
};
use xrayr_rs::{config::*, panel::*, reality::*, wire::*};
fn profile() -> Node {
    serde_yaml::from_str::<Config>(include_str!("../example.yml"))
        .unwrap()
        .nodes
        .remove(0)
}
#[test]
fn go_hello() {
    let mut r = profile().controller_config.reality;
    for (raw, hybrid) in [
        (include_bytes!("data/chrome").as_slice(), true),
        (include_bytes!("data/hellochrome_120").as_slice(), false),
    ] {
        assert_eq!(
            authenticate(raw, &r, 0),
            Some(Accepted {
                version: [26, 3, 27],
                offered_hybrid: hybrid
            })
        );
        for n in 0..raw.len() {
            assert!(authenticate(&raw[..n], &r, 0).is_none())
        }
        let mut corrupt = raw.to_vec();
        corrupt[40] ^= 1;
        assert!(authenticate(&corrupt, &r, 0).is_none());
        r.min_client_ver = Some("26.4".into());
        assert!(authenticate(raw, &r, 0).is_none());
        r.min_client_ver = None;
        r.max_time_diff = 100;
        assert!(authenticate(raw, &r, 0).is_none());
        r.max_time_diff = 0;
        r.short_ids = vec!["abce".into()];
        assert!(authenticate(raw, &r, 0).is_none());
        r.short_ids = vec!["abcd".into()];
    }
}
#[test]
fn go_frames() {
    let mut stream = include_bytes!("data/vision").as_slice();
    let req = request(&mut stream, |_| true).unwrap();
    assert_eq!(req.addons.flow, "xtls-rprx-vision");
    assert_eq!(req.target, Target::Tcp("example.com".into(), 443));
    let close = OuterClose::default();
    let mut v = Vision::new(req.id, close.clone());
    for expected in [Mode::Continue, Mode::Direct] {
        let mut out = vec![];
        assert_eq!(v.read_frame(&mut stream, &mut out).unwrap(), expected);
        assert_eq!(out, b"hello");
    }
    assert!(stream.is_empty());
    let mut closed = false;
    close
        .finish(
            || panic!("unexpected outer alert"),
            || {
                closed = true;
                Ok(())
            },
        )
        .unwrap();
    assert!(closed)
}
#[test]
fn writer_close() {
    for mode in [Mode::Continue, Mode::End, Mode::Direct] {
        let state = OuterClose::default();
        let mut writer = Vision::new(uuid::Uuid::nil(), state.clone());
        let mut bytes = vec![];
        writer
            .write_frame(&mut bytes, b"hello", &[0; 16], mode)
            .unwrap();
        let mut alert = false;
        state
            .finish(
                || {
                    alert = true;
                    Ok(())
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(alert, mode != Mode::Direct);
    }
}
#[test]
fn limits() {
    let a = profile().api_config;
    let mut users = vec![User {
        id: 1,
        uuid: uuid::Uuid::nil().to_string(),
        alive_ip: 3,
        node_iplimit: 2,
        node_speedlimit: 4.,
        ..Default::default()
    }];
    assert!(
        snapshot(&a, std::mem::take(&mut users), &Default::default())
            .unwrap()
            .is_empty()
    );
    let u = User {
        id: 1,
        uuid: uuid::Uuid::nil().to_string(),
        alive_ip: 3,
        node_iplimit: 2,
        node_speedlimit: 4.,
    };
    assert_eq!(
        snapshot(&a, vec![u], &[(1, 1)].into()).unwrap()[&uuid::Uuid::nil()],
        Account {
            auth: None,
            uid: 1,
            devices: 1,
            bytes_sec: 500000
        }
    );
}
#[test]
fn panel_http() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut n = profile();
    n.api_config.api_host = format!("http://{}", l.local_addr().unwrap());
    n.check().unwrap();
    let task = std::thread::spawn(move || {
        for (i, data) in [
            r#"{"server":"host;443;0;tcp;tls;"}"#,
            r#"[{"id":1,"uuid":"00000000-0000-0000-0000-000000000000"}]"#,
            "null",
            "null",
            "null",
        ]
        .iter()
        .enumerate()
        {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(&mut s);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                assert!(r.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                head += &line
            }
            assert!(head.contains("key=demo") && head.contains("muKey=demo"));
            if i > 0 {
                assert!(head.contains("node_id=9"))
            }
            if i == 2 {
                assert!(head.to_lowercase().contains("if-none-match: abc"));
                s.write_all(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n")
                    .unwrap();
                continue;
            }
            if i >= 3 {
                let len: usize = head
                    .to_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(j["data"][0]["user_id"], 1);
                if i == 3 {
                    assert_eq!(j["data"][0]["u"], 7);
                    assert_eq!(j["data"][0]["d"], 12)
                } else {
                    assert_eq!(j["data"][0]["ip"], "127.0.0.1")
                }
            }
            let msg = format!(r#"{{"ret":1,"data":{data}}}"#);
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: abc\r\nConnection: close\r\n\r\n{}",
                msg.len(),
                msg
            )
            .unwrap()
        }
    });
    let mut c = Client::new(&n.api_config);
    assert_eq!(c.port().unwrap(), 443);
    assert_eq!(c.refresh().unwrap(), (0, 1));
    assert_eq!(c.refresh().unwrap(), (0, 0));
    c.traffic(&[(1, 7, 12)]).unwrap();
    c.alive(&[(1, "127.0.0.1".parse().unwrap())]).unwrap();
    task.join().unwrap()
}
#[test]
fn concurrent_accounting() {
    use std::time::{Duration, Instant};
    use xrayr_rs::accounting::Ledger;
    let mut l = Ledger::default();
    let id = uuid::Uuid::nil();
    l.apply(
        &[(
            id,
            Account {
                auth: None,
                uid: 4,
                devices: 1,
                bytes_sec: 1000,
            },
        )]
        .into(),
    )
    .unwrap();
    let m = l.admit(&id, "127.0.0.1".parse().unwrap()).unwrap();
    assert!(l.admit(&id, "127.0.0.2".parse().unwrap()).is_err());
    let t = Instant::now();
    assert_eq!(m.reserve(1000, t).unwrap(), Duration::ZERO);
    assert_eq!(m.reserve(500, t).unwrap(), Duration::from_millis(500));
    m.record(4, 10);
    assert!(l.flush_traffic(|_| Err("unavailable")).is_err());
    assert_eq!(m.pending(), (4, 10));
    l.flush_traffic(|rows| {
        assert_eq!(rows, &[(4, 4, 10)]);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..10000 {
                        m.record(1, 2)
                    }
                });
            }
        });
        Ok(())
    })
    .unwrap();
    assert_eq!(m.pending(), (80000, 160000));
    l.apply(&Users::new()).unwrap();
    assert!(l.admit(&id, "127.0.0.1".parse().unwrap()).is_err());
    l.flush_traffic(|rows| {
        assert_eq!(rows, &[(4, 80000, 160000)]);
        Ok(())
    })
    .unwrap();
}
#[test]
fn fragmented_ingress() {
    use xrayr_rs::ingress::inspect;
    let p = profile();
    let peer = "127.0.0.1:4333".parse().unwrap();
    for prefix in [
        b"PROXY TCP4 192.0.2.1 192.0.2.2 443 8443\r\n".as_slice(),
        b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x01\xc0\0\x02\x02\x01\xbb\x20\xfb"
            .as_slice(),
    ] {
        let mut stream = prefix.to_vec();
        for chunk in include_bytes!("data/chrome").chunks(50) {
            stream.extend([22, 3, 1, 0, chunk.len() as u8]);
            stream.extend_from_slice(chunk);
        }
        let mut s = stream.as_slice();
        let g = inspect(&mut s, peer, &p.controller_config, 0).unwrap();
        assert!(s.is_empty());
        assert_eq!(g.peer, "192.0.2.1:443".parse().unwrap());
        assert!(g.client.unwrap().offered_hybrid);
        assert_eq!(g.records, &stream[prefix.len()..]);
        assert!(inspect(&mut g.records.as_slice(), peer, &p.controller_config, 0).is_err());
    }
}

#[test]
fn periodic_panel_retry_revocation_and_rate_change() {
    use std::{sync::mpsc, time::Duration};
    use xrayr_rs::sync::PanelSync;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut n = profile();
    assert_eq!(n.controller_config.interval, 60);
    n.api_config.api_host = format!("http://{}", l.local_addr().unwrap());
    let id = uuid::Uuid::nil();
    let ip = "127.0.0.1".parse().unwrap();
    let (stop, rx) = mpsc::channel();
    let task = std::thread::spawn(move || {
        let row = format!(r#"{{"id":9,"uuid":"{id}","node_iplimit":1}}"#);
        let limited = row.replace("node_iplimit", "node_speedlimit");
        for (i, path) in [
            "users", "traffic", "users", "traffic", "aliveip", "users", "aliveip", "users",
            "traffic", "users",
        ]
        .iter()
        .enumerate()
        {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(&mut s);
            let mut request = String::new();
            r.read_line(&mut request).unwrap();
            assert!(request.contains(&format!("/{path}?")), "{i} {request}");
            let mut len = 0;
            loop {
                let mut line = String::new();
                assert!(r.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_lowercase().strip_prefix("content-length: ") {
                    len = v.trim().parse().unwrap();
                }
            }
            if len > 0 {
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let item = &v["data"][0];
                assert_eq!(item["user_id"], 9);
                if *path == "traffic" {
                    let (u, d) = match i {
                        1 => (5, 6),
                        3 => (7, 9),
                        8 => (1, 2),
                        _ => unreachable!(),
                    };
                    assert_eq!(item["u"], u);
                    assert_eq!(item["d"], d);
                } else {
                    assert_eq!(item["ip"], "127.0.0.1");
                }
            }
            let data = match i {
                0 => format!("[{row}]"),
                2 => format!("[{limited}]"),
                5 => format!("[{row},{}]", row.replace("00000000-", "10000000-")),
                _ => "[]".to_owned(),
            };
            let ret = if i == 1 { 0 } else { 1 };
            if i == 9 {
                stop.send(()).unwrap();
            }
            let body = format!(r#"{{"ret":{ret},"data":{data}}}"#);
            write!(
                s,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let mut panel = PanelSync::start(&n.api_config).unwrap();
    let directory = panel.directory();
    let meter = directory.admit(&id, ip).unwrap();
    meter.record(5, 6);
    assert_eq!(panel.tick(), Err("report rejected"));
    assert_eq!(meter.pending(), (5, 6));
    assert!(meter.reserve_live(250000).unwrap() >= Duration::from_secs(1));
    meter.record(2, 3);
    assert_eq!(panel.tick(), Err("duplicate UID"));
    assert!(directory.contains(&id));
    assert_eq!(meter.pending(), (0, 0));
    assert_eq!(panel.tick().unwrap(), (1, 0));
    assert!(directory.admit(&id, ip).is_err());
    meter.record(1, 2);
    drop(meter);
    panel.run(Duration::from_millis(10), rx).unwrap();
    task.join().unwrap();
}
