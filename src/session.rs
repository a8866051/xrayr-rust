//! Authenticated TCP sessions and a separate fixed-target test adapter.
use crate::{
    accounting::Directory,
    config::Controller,
    ingress,
    wire::{self, Mode, OuterClose, Target, Vision},
};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use ring::hmac;
use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// REALITY fixes CertificateVerify to Ed25519 for authenticated Xray peers.
// This is specific to REALITY, never used for ordinary HTTPS clients.
#[derive(Debug)]
struct RealitySigner(Arc<dyn rustls::sign::SigningKey>);
impl rustls::sign::SigningKey for RealitySigner {
    fn choose_scheme(
        &self,
        _: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        self.0.choose_scheme(&[rustls::SignatureScheme::ED25519])
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}
fn tls(key: &[u8]) -> Result<ServerConnection> {
    let signer = KeyPair::generate_for(&PKCS_ED25519)?;
    let cert = CertificateParams::default().self_signed(&signer)?;
    let mut der = cert.der().to_vec();
    let mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA512, key),
        signer.public_key_raw(),
    );
    let n = der.len().checked_sub(64).ok_or("certificate format")?;
    if der.get(n - 3..n) != Some(&[3, 65, 0]) {
        return Err("invalid signature encoding".into());
    }
    der[n..].copy_from_slice(mac.as_ref());
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
    provider.kx_groups = vec![X25519MLKEM768, X25519];
    let mut certified = rustls::sign::CertifiedKey::from_der(
        vec![CertificateDer::from(der)],
        PrivatePkcs8KeyDer::from(signer.serialize_der()).into(),
        &provider,
    )?;
    certified.key = Arc::new(RealitySigner(certified.key));
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.send_tls13_tickets = 0;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(ServerConnection::new(Arc::new(config))?)
}
fn ingest(c: &mut ServerConnection, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        if c.read_tls(&mut data)? == 0 {
            return Err("short record".into());
        }
        c.process_new_packets()?;
    }
    Ok(())
}
fn flush(c: &mut ServerConnection, s: &mut TcpStream) -> io::Result<()> {
    while c.wants_write() {
        if c.write_tls(s)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    Ok(())
}
// Read one complete outer record, leaving any subsequent Direct bytes on the socket.
fn record(c: &mut ServerConnection, s: &mut TcpStream, data: &mut Vec<u8>) -> Result<()> {
    let mut h = [0; 5];
    s.read_exact(&mut h)?;
    let n = u16::from_be_bytes([h[3], h[4]]) as usize;
    if n > 16640 {
        return Err("oversize TLS record".into());
    }
    data.resize(n + 5, 0);
    data[..5].copy_from_slice(&h);
    s.read_exact(&mut data[5..])?;
    ingest(c, data)?;
    flush(c, s)?;
    Ok(())
}
pub fn loopback(
    s: TcpStream,
    cfg: &Controller,
    ledger: &Directory,
    target: SocketAddr,
) -> Result<String> {
    let peer = s.peer_addr()?;
    if !peer.ip().is_loopback() || !target.ip().is_loopback() {
        return Err("loopback only".into());
    }
    serve(
        s,
        cfg,
        ledger,
        Some(target),
        crate::config::Connection::default(),
    )
}
pub(crate) fn dial(host: &str, port: u16, local: bool) -> io::Result<TcpStream> {
    if port == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut error = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for addr in (host, port).to_socket_addrs()?.take(8) {
        if local && !addr.ip().is_loopback() {
            continue;
        }
        match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
            Ok(stream) => return Ok(stream),
            Err(err) => error = err,
        }
    }
    Err(error)
}
pub fn serve(
    mut s: TcpStream,
    cfg: &Controller,
    ledger: &Directory,
    fixed: Option<SocketAddr>,
    limits: crate::config::Connection,
) -> Result<String> {
    let peer = s.peer_addr()?;
    s.set_nonblocking(false)?;
    let handshake = Duration::from_secs(limits.handshake);
    let idle = Duration::from_secs(limits.conn_idle);
    s.set_read_timeout(Some(handshake))?;
    s.set_write_timeout(Some(handshake))?;
    s.set_nodelay(true)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let hello = ingress::inspect(&mut s, peer, cfg, now)?;
    let Some(key) = hello
        .auth_key
        .filter(|_| hello.random.is_some_and(|r| ledger.2.accept(r)))
    else {
        if fixed.is_some() {
            return Err("authentication failed".into());
        }
        let (host, port) = cfg
            .reality
            .dest
            .rsplit_once(':')
            .ok_or("invalid destination")?;
        let mut remote = dial(
            host.trim_matches(['[', ']']),
            port.parse()?,
            cfg.listen.is_loopback(),
        )?;
        for stream in [&s, &remote] {
            stream.set_read_timeout(Some(idle))?;
            stream.set_write_timeout(Some(handshake))?;
        }
        remote.write_all(&hello.records)?;
        let mut upstream = remote.try_clone()?;
        let mut reader = s.try_clone()?;
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let _ = io::copy(&mut reader, &mut upstream);
                let _ = upstream.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut remote, &mut s);
            let _ = s.shutdown(Shutdown::Both);
        });
        return Ok("fallback".into());
    };
    let mut c = tls(&*key)?;
    drop(key);
    ingest(&mut c, &hello.records)?;
    flush(&mut c, &mut s)?;
    let mut encrypted_record = Vec::new();
    while c.is_handshaking() {
        record(&mut c, &mut s, &mut encrypted_record)?
    }
    let group = format!(
        "{:?}",
        c.negotiated_key_exchange_group()
            .ok_or("missing group")?
            .name()
    );
    let mut plain = Vec::new();
    let mut scratch = [0; 16384];
    fn drain(c: &mut ServerConnection, buf: &mut Vec<u8>, tmp: &mut [u8]) -> io::Result<()> {
        loop {
            match c.reader().read(tmp) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
    let req = loop {
        drain(&mut c, &mut plain, &mut scratch)?;
        let mut r = plain.as_slice();
        match wire::request(&mut r, |id| ledger.contains(&id)) {
            Ok(req) => {
                plain.drain(..plain.len() - r.len());
                break req;
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && plain.len() < 1024 => {
                record(&mut c, &mut s, &mut encrypted_record)?
            }
            Err(e) => return Err(e.into()),
        }
    };
    if req.addons.flow != "xtls-rprx-vision" {
        return Err("unexpected flow".into());
    }
    if let Some(expected) = fixed {
        if req.target != Target::Tcp(expected.ip().to_string(), expected.port()) {
            return Err("unexpected target".into());
        }
    }
    let meter = ledger.admit(&req.id, hello.peer.ip())?;
    let throttle = |n: usize| -> Result<()> {
        let wait = meter.reserve_live(n.try_into()?)?;
        if !wait.is_zero() {
            std::thread::sleep(wait)
        }
        Ok(())
    };
    use crate::endpoint::Endpoint;
    let local = fixed.is_some() || cfg.listen.is_loopback();
    let mut dest = match req.target {
        Target::Tcp(host, port) => {
            ledger.1.check(meter.uid, "tcp", &host, port)?;
            let stream = dial(&host, port, local)?;
            stream.set_nodelay(true)?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            Endpoint::Tcp(stream)
        }
        Target::Mux => Endpoint::Xudp {
            rules: ledger.1.clone(),
            uid: meter.uid,
            pending: Vec::new(),
            route: None,
            local,
        },
        _ => return Err("unsupported command".into()),
    };
    s.set_read_timeout(Some(idle))?;
    c.writer().write_all(&[0, 0])?;
    flush(&mut c, &mut s)?;
    let close = OuterClose::default();
    let mut up = Vision::new(req.id, close.clone());
    let mut down = Vision::new(req.id, close.clone());
    let mut first = true;
    let mut uplink = Mode::Continue;
    let mut downlink = Mode::Continue;
    let mut out = Vec::new();
    let mut inner = Vec::new();
    loop {
        if uplink == Mode::Continue {
            while plain.len() >= if first { 21 } else { 5 } {
                let i = if first { 16 } else { 0 };
                let size = i
                    + 5
                    + u16::from_be_bytes([plain[i + 1], plain[i + 2]]) as usize
                    + u16::from_be_bytes([plain[i + 3], plain[i + 4]]) as usize;
                if plain.len() < size {
                    break;
                }
                uplink = up.read_frame(&mut plain.as_slice(), &mut out)?;
                first = false;
                plain.drain(..size);
                throttle(out.len())?;
                dest.write_all(&out)?;
                meter.record(out.len() as u64, 0);

                if uplink != Mode::Continue {
                    break;
                }
            }
        }
        if uplink != Mode::Continue && !plain.is_empty() {
            throttle(plain.len())?;
            dest.write_all(&plain)?;
            meter.record(plain.len() as u64, 0);
            plain.clear();
        }
        let (client_ready, target_ready) = dest.wait(&s, idle)?;
        if client_ready {
            if uplink == Mode::Direct {
                let n = s.read(&mut scratch)?;
                if n == 0 {
                    break;
                }
                throttle(n)?;
                dest.write_all(&scratch[..n])?;
                meter.record(n as u64, 0)
            } else {
                if s.peek(&mut [0])? == 0 {
                    break;
                }
                record(&mut c, &mut s, &mut encrypted_record)?;
                drain(&mut c, &mut plain, &mut scratch)?
            }
        }
        if target_ready {
            let n = dest.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            throttle(n)?;
            meter.record(0, n as u64);

            if downlink == Mode::Direct {
                s.write_all(&scratch[..n])?
            } else if downlink == Mode::End {
                c.writer().write_all(&scratch[..n])?;
                flush(&mut c, &mut s)?;
            } else {
                inner.extend_from_slice(&scratch[..n]);
                if !matches!(inner[0], 20..=23)
                    || (inner.len() > 1 && inner[1] != 3)
                    || uplink == Mode::End
                {
                    downlink = Mode::End;
                    out.clear();
                    down.write_frame(&mut out, &inner, &[], downlink)?;
                    c.writer().write_all(&out)?;
                    flush(&mut c, &mut s)?;
                    inner.clear();
                    continue;
                }
                while inner.len() >= 5 {
                    let len = 5 + u16::from_be_bytes([inner[3], inner[4]]) as usize;
                    if len > 16645 {
                        return Err("invalid TLS record".into());
                    }
                    if inner.len() < len {
                        break;
                    }
                    if inner[0] == 23 && uplink == Mode::Direct {
                        downlink = Mode::Direct
                    }
                    out.clear();
                    down.write_frame(&mut out, &inner[..len], &[], downlink)?;
                    c.writer().write_all(&out)?;
                    flush(&mut c, &mut s)?;
                    inner.drain(..len);
                    if downlink == Mode::Direct {
                        s.write_all(&inner)?;
                        inner.clear();
                        break;
                    }
                }
            }
        }
    }
    close.finish(
        || {
            c.send_close_notify();
            flush(&mut c, &mut s)
        },
        || Ok(()),
    )?;
    drop(s);
    Ok(format!("{group} up={uplink:?} down={downlink:?}"))
}

pub(crate) fn wait_readable(
    client: &TcpStream,
    target: &impl std::os::fd::AsFd,
    timeout: Duration,
) -> io::Result<(bool, bool)> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let start = Instant::now();
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        let ts = Timespec {
            tv_sec: left.as_secs() as _,
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut fds = [
            PollFd::new(client, PollFlags::IN),
            PollFd::new(target, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&ts)) {
            Err(rustix::io::Errno::INTR) if !left.is_zero() => continue,
            Err(err) => return Err(err.into()),
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => {
                let [a, b] = fds.map(|fd| fd.revents());
                if (a | b).contains(PollFlags::NVAL) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                // Read on HUP/ERR too, so queued bytes are consumed before EOF.
                return Ok((!a.is_empty(), !b.is_empty()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (listener.accept().unwrap().0, peer)
    }
    #[test]
    fn idle_then_target_then_client_eof() {
        let (client, peer) = pair();
        let (mut target, mut site) = pair();
        assert_eq!(
            wait_readable(&client, &target, Duration::from_millis(5))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let timeout = Duration::from_secs(1);
        site.write_all(b"x").unwrap();
        assert_eq!(
            wait_readable(&client, &target, timeout).unwrap(),
            (false, true)
        );
        target.read_exact(&mut [0]).unwrap();
        drop(peer);
        assert_eq!(
            wait_readable(&client, &target, timeout).unwrap(),
            (true, false)
        );
    }
}
