use crate::{
    accounting::Directory,
    config::Connection,
    session::{dial, wait_readable},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket},
    time::{Duration, Instant},
};
use tungstenite::{
    Message,
    handshake::server::{Request, Response},
    protocol::WebSocketConfig,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Clone)]
pub(crate) struct Route {
    path: String,
    host: String,
}
impl Route {
    pub fn parse(v: &serde_json::Value) -> crate::panel::Result<Self> {
        if !matches!(v["network"].as_str(), Some("ws" | "websocket")) {
            return Err("expected Trojan ws network");
        }
        let path = v["path"]
            .as_str()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("");
        let host = v["host"].as_str().unwrap_or("");
        Ok(Self {
            path: format!("/{}", path.trim_start_matches('/')),
            host: host.into(),
        })
    }
}
// After authentication, drain buffered WS frames before polling both sockets.
// Writes remain blocking with a timeout to bound backpressure.
#[derive(Debug)]
struct Socket {
    tcp: TcpStream,
    deadline: Option<Instant>,
}
impl Read for Socket {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if let Some(end) = self.deadline {
            let t = end
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            self.tcp.set_read_timeout(Some(t))?;
        }
        self.tcp.read(b)
    }
}
impl Write for Socket {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self.tcp.write(b) {
            Err(e) if self.deadline.is_none() && e.kind() == io::ErrorKind::WouldBlock => {
                self.tcp.set_nonblocking(false)?;
                let n = self.tcp.write(b);
                self.tcp.set_nonblocking(true)?;
                n
            }
            r => r,
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn addr(b: &[u8]) -> Result<Option<(String, u16, usize)>> {
    if b.len() < 2 {
        return Ok(None);
    }
    let n = match b[0] {
        1 => 5,
        4 => 17,
        3 if b[1] > 0 => 2 + b[1] as usize,
        _ => return Err("bad address".into()),
    };
    if b.len() < n + 2 {
        return Ok(None);
    }
    let host = match b[0] {
        1 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&b[1..n])?).to_string(),
        4 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..n])?).to_string(),
        _ => std::str::from_utf8(&b[2..n])?.to_owned(),
    };
    Ok(Some((host, u16::from_be_bytes([b[n], b[n + 1]]), n + 2)))
}
enum Target {
    Tcp(TcpStream),
    Udp(Option<(String, u16, UdpSocket, Vec<u8>)>),
}
pub(crate) fn serve(
    s: TcpStream,
    route: Route,
    users: &Directory,
    limits: Connection,
    local: bool,
) -> Result<String> {
    let mut ip = s.peer_addr()?.ip();
    let hs = Duration::from_secs(limits.handshake);
    let idle = Duration::from_secs(limits.conn_idle);
    s.set_nonblocking(false)?;
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(hs))?;
    let socket = Socket {
        tcp: s,
        deadline: Some(Instant::now() + hs),
    };
    let mut data = Vec::new();
    let cfg = WebSocketConfig::default()
        .read_buffer_size(16384)
        .write_buffer_size(16384)
        .max_message_size(Some(1 << 20))
        .max_frame_size(Some(1 << 20));
    let mut ws = tungstenite::accept_hdr_with_config(
        socket,
        |req: &Request, mut res: Response| {
            let h = req.headers();
            let host = h.get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
            if req.uri().path() != route.path
                || !(route.host.is_empty()
                    || host.eq_ignore_ascii_case(&route.host)
                    || host
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(&route.host))
            {
                return Err(tungstenite::http::Response::builder()
                    .status(404)
                    .body(None)
                    .unwrap());
            }
            if let Some(forwarded) = h
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
            {
                ip = forwarded
            }
            if let Some(v) = h.get("sec-websocket-protocol") {
                if let Ok(bytes) = URL_SAFE_NO_PAD.decode(v.as_bytes()) {
                    data = bytes;
                    res.headers_mut()
                        .insert("sec-websocket-protocol", v.clone());
                }
            }
            Ok(res)
        },
        Some(cfg),
    )
    .map_err(|_| "WebSocket upgrade failed")?;
    let (cmd, host, port, offset) = loop {
        if data.len() >= 59 {
            if &data[56..58] != b"\r\n" || !matches!(data[58], 1 | 3) {
                return Err("bad Trojan request".into());
            }
            if let Some((h, p, n)) = addr(&data[59..])? {
                let end = 59 + n;
                if data.len() >= end + 2 {
                    if &data[end..end + 2] != b"\r\n" {
                        return Err("bad delimiter".into());
                    }
                    break (data[58], h, p, end + 2);
                }
            }
        }
        match ws.read()? {
            Message::Binary(b) => data.extend_from_slice(&b),
            Message::Ping(_) | Message::Pong(_) => ws.flush()?,
            _ => return Err("expected binary request".into()),
        }
    };
    let meter = users.trojan(data[..56].try_into()?, ip)?;
    data.drain(..offset);
    let mut target = if cmd == 1 {
        users.1.check(meter.uid, "tcp", &host, port)?;
        let t = dial(&host, port, local)?;
        t.set_nodelay(true)?;
        t.set_write_timeout(Some(Duration::from_secs(10)))?;
        Target::Tcp(t)
    } else {
        Target::Udp(None)
    };
    ws.get_mut().deadline = None;
    ws.get_ref().tcp.set_nonblocking(true)?;
    let mut buf = vec![0; 65536];
    let throttle = |n: usize| -> Result<()> {
        let d = meter.reserve_live(n.try_into()?)?;
        if !d.is_zero() {
            std::thread::sleep(d)
        }
        Ok(())
    };
    let mut udp_buf = Vec::new();
    loop {
        if !data.is_empty() {
            match &mut target {
                Target::Tcp(t) => {
                    throttle(data.len())?;
                    t.write_all(&data)?;
                    meter.record(data.len() as u64, 0);
                }
                Target::Udp(slot) => {
                    udp_buf.extend_from_slice(&data);
                    let mut used = 0;
                    while let Some((h, p, n)) = addr(&udp_buf[used..])? {
                        let packet = &udp_buf[used..];
                        if packet.len() < n + 4 {
                            break;
                        }
                        let size = u16::from_be_bytes([packet[n], packet[n + 1]]) as usize;
                        if &packet[n + 2..n + 4] != b"\r\n" || p == 0 {
                            return Err("invalid datagram".into());
                        }
                        if packet.len() < n + 4 + size {
                            break;
                        }
                        if !slot
                            .as_ref()
                            .is_some_and(|(name, port, _, _)| *name == h && *port == p)
                        {
                            users.1.check(meter.uid, "udp", &h, p)?;
                            let dst = (h.as_str(), p)
                                .to_socket_addrs()?
                                .find(|a| !local || a.ip().is_loopback())
                                .ok_or("no address")?;
                            let udp = UdpSocket::bind(if dst.is_ipv4() {
                                "0.0.0.0:0"
                            } else {
                                "[::]:0"
                            })?;
                            udp.connect(dst)?;
                            *slot = Some((h, p, udp, packet[..n].to_vec()));
                        }
                        throttle(size)?;
                        slot.as_ref()
                            .unwrap()
                            .2
                            .send(&packet[n + 4..n + 4 + size])?;
                        meter.record(size as u64, 0);
                        used += n + 4 + size;
                    }
                    udp_buf.drain(..used);
                }
            }
            data.clear();
        }
        let buffered = match ws.read() {
            Ok(Message::Binary(b)) => {
                data.extend_from_slice(&b);
                true
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => {
                ws.flush()?;
                true
            }
            Ok(Message::Close(_)) => {
                let _ = ws.flush();
                break;
            }
            Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => false,
            _ => return Err("WebSocket closed or invalid".into()),
        };
        let tcp = &ws.get_ref().tcp;
        let timeout = if buffered { Duration::ZERO } else { idle };
        let ready = match &target {
            Target::Tcp(t) => wait_readable(tcp, t, timeout),
            Target::Udp(Some((_, _, u, _))) => wait_readable(tcp, u, timeout),
            Target::Udp(None) => wait_readable(tcp, tcp, timeout).map(|(a, _)| (a, false)),
        };
        if buffered
            && ready
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
        {
            continue;
        }
        if ready?.1 {
            let (out, n) = match &mut target {
                Target::Tcp(t) => {
                    let n = t.read(&mut buf[..16384])?;
                    if n == 0 {
                        let _ = ws.close(None);
                        break;
                    }
                    (buf[..n].to_vec(), n)
                }
                Target::Udp(Some((_, _, u, a))) => {
                    let n = u.recv(&mut buf)?;
                    let mut b = a.clone();
                    b.extend_from_slice(&(n as u16).to_be_bytes());
                    b.extend_from_slice(b"\r\n");
                    b.extend_from_slice(&buf[..n]);
                    (b, n)
                }
                _ => unreachable!(),
            };
            throttle(n)?;
            ws.send(Message::Binary(out.into()))?;
            meter.record(0, n as u64)
        }
    }
    Ok("Trojan WS".into())
}
