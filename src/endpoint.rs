use crate::session::wait_readable;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    time::Duration,
};
pub(crate) enum Endpoint {
    Tcp(TcpStream),
    Xudp {
        pending: Vec<u8>,
        rules: crate::rules::Rules,
        uid: i64,
        route: Option<([u8; 2], SocketAddr, UdpSocket)>,
        local: bool,
    },
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn address(
    mut bytes: &[u8],
    local: bool,
    rules: &crate::rules::Rules,
    uid: i64,
) -> io::Result<SocketAddr> {
    let mut head = [0; 3];
    bytes.read_exact(&mut head)?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    if port == 0 {
        return Err(invalid());
    }
    let host = match head[2] {
        1 => {
            let mut a = [0; 4];
            bytes.read_exact(&mut a)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut a = [0; 16];
            bytes.read_exact(&mut a)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        2 => {
            let mut n = [0];
            bytes.read_exact(&mut n)?;
            let mut name = vec![0; n[0] as usize];
            bytes.read_exact(&mut name)?;
            String::from_utf8(name).map_err(|_| invalid())?
        }
        _ => return Err(invalid()),
    };
    if !matches!(bytes.len(), 0 | 8) {
        return Err(invalid());
    }
    rules.check(uid, "udp", &host, port)?;
    (host.as_str(), port)
        .to_socket_addrs()?
        .find(|a| !local || a.ip().is_loopback())
        .ok_or_else(invalid)
}
impl Endpoint {
    pub fn wait(&self, client: &TcpStream, idle: Duration) -> io::Result<(bool, bool)> {
        match self {
            Self::Tcp(s) => wait_readable(client, s, idle),
            Self::Xudp {
                route: Some((_, _, udp)),
                ..
            } => wait_readable(client, udp, idle),
            Self::Xudp { .. } => wait_readable(client, client, idle).map(|(a, _)| (a, false)),
        }
    }
    pub fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Self::Xudp {
            pending,
            rules,
            uid,
            route,
            local,
        } = self
        else {
            if let Self::Tcp(s) = self {
                return s.write_all(bytes);
            }
            unreachable!()
        };
        pending.extend_from_slice(bytes);
        while pending.len() >= 2 {
            let n = u16::from_be_bytes([pending[0], pending[1]]) as usize;
            if !(4..=512).contains(&n) {
                return Err(invalid());
            }
            if pending.len() < n + 2 {
                break;
            }
            let meta = &pending[2..n + 2];
            let id = [meta[0], meta[1]];
            if meta[3] & 1 == 0 {
                if meta[2] == 3 {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                pending.drain(..n + 2);
                continue;
            }
            if pending.len() < n + 4 {
                break;
            }
            let len = u16::from_be_bytes([pending[n + 2], pending[n + 3]]) as usize;
            let end = n + 4 + len;
            if pending.len() < end {
                break;
            }
            if !matches!(meta[2], 1 | 2) {
                return Err(invalid());
            }
            if meta.len() > 4 {
                if meta[4] != 2 {
                    return Err(invalid());
                }
                let peer = address(&meta[5..], *local, rules, *uid)?;
                if !route
                    .as_ref()
                    .is_some_and(|(sid, a, _)| *a == peer && *sid == id)
                {
                    let socket = UdpSocket::bind(if peer.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    })?;
                    socket.connect(peer)?;
                    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                    *route = Some((id, peer, socket));
                }
            }
            let (sid, _, socket) = route.as_ref().ok_or_else(invalid)?;
            if *sid != id {
                return Err(invalid());
            }
            if socket.send(&pending[n + 4..end])? != len {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending.drain(..end);
        }
        Ok(())
    }
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Xudp {
                route: Some((id, addr, s)),
                ..
            } => {
                let mut hdr = vec![0, 0, id[0], id[1], 2, 1, 2];
                hdr.extend(addr.port().to_be_bytes());
                match addr.ip() {
                    std::net::IpAddr::V4(a) => {
                        hdr.push(1);
                        hdr.extend(a.octets())
                    }
                    std::net::IpAddr::V6(a) => {
                        hdr.push(3);
                        hdr.extend(a.octets())
                    }
                }
                let n = hdr.len();
                hdr[1] = (n - 2) as u8;
                buf[..n].copy_from_slice(&hdr);
                let count = s.recv(&mut buf[n + 2..])?;
                buf[n..n + 2].copy_from_slice(&(count as u16).to_be_bytes());
                Ok(n + 2 + count)
            }
            _ => Err(invalid()),
        }
    }
}
