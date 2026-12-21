//! Bounded record reader for a trusted PROXY sender. No socket is opened here.
use crate::{
    config::Controller,
    reality::{Accepted, verify},
};
use std::{
    io::{self, Read},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn take<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}
pub fn proxy(r: &mut impl Read, peer: SocketAddr) -> io::Result<SocketAddr> {
    let prefix = take::<6>(r)?;
    if &prefix == b"PROXY " {
        let mut line = Vec::with_capacity(102);
        while line.len() < 102 {
            line.push(take::<1>(r)?[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        if !line.ends_with(b"\r\n") {
            return Err(bad());
        }
        let fields: Vec<_> = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| bad())?
            .split(' ')
            .collect();
        if fields.first() == Some(&"UNKNOWN") {
            return Ok(peer);
        }
        let [family, src, dst, a, b] = fields.as_slice() else {
            return Err(bad());
        };
        let src = SocketAddr::new(
            src.parse().map_err(|_| bad())?,
            a.parse().map_err(|_| bad())?,
        );
        let dst = SocketAddr::new(
            dst.parse().map_err(|_| bad())?,
            b.parse().map_err(|_| bad())?,
        );
        if !matches!(
            (*family, src.is_ipv4(), dst.is_ipv4()),
            ("TCP4", true, true) | ("TCP6", false, false)
        ) {
            return Err(bad());
        }
        return Ok(src);
    }
    if &prefix != b"\r\n\r\n\0\r" || &take::<6>(r)? != b"\nQUIT\n" {
        return Err(bad());
    }
    let [cmd, af, a, b] = take(r)?;
    let n = u16::from_be_bytes([a, b]) as usize;
    let mut body = vec![0; n];
    r.read_exact(&mut body)?;
    match (cmd, af, n) {
        (0x20, _, _) => Ok(peer),
        (0x21, 0x11, 12..) => Ok(SocketAddr::new(
            Ipv4Addr::new(body[0], body[1], body[2], body[3]).into(),
            u16::from_be_bytes([body[8], body[9]]),
        )),
        (0x21, 0x21, 36..) => Ok(SocketAddr::new(
            Ipv6Addr::from(take::<16>(&mut body.as_slice())?).into(),
            u16::from_be_bytes([body[32], body[33]]),
        )),
        _ => Err(bad()),
    }
}
pub struct Greeting {
    pub(crate) random: Option<[u8; 32]>,
    pub peer: SocketAddr,
    pub client: Option<Accepted>,
    pub records: Vec<u8>,
    pub(crate) auth_key: Option<zeroize::Zeroizing<[u8; 32]>>,
}
pub fn inspect(
    r: &mut impl Read,
    peer: SocketAddr,
    cfg: &Controller,
    now: u64,
) -> io::Result<Greeting> {
    let peer = if cfg.proxy { proxy(r, peer)? } else { peer };
    let mut records = Vec::new();
    let mut hello = Vec::new();
    for _ in 0..64 {
        let h = take::<5>(r)?;
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        if h[0] != 22 || h[1] != 3 || !(1..=16384).contains(&n) || hello.len() + n > 65535 {
            return Err(bad());
        }
        let start = hello.len();
        hello.resize(start + n, 0);
        r.read_exact(&mut hello[start..])?;
        records.extend_from_slice(&h);
        records.extend_from_slice(&hello[start..]);
        if hello.len() >= 4 {
            let len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize + 4;
            if len > 65535 || hello[0] != 1 {
                return Err(bad());
            }
            if hello.len() >= len {
                let (client, auth_key) = verify(&hello[..len], &cfg.reality, now).unzip();
                return Ok(Greeting {
                    random: hello.get(6..38).and_then(|s| s.try_into().ok()),
                    peer,
                    client,
                    auth_key,
                    records,
                });
            }
        }
    }
    Err(bad())
}
