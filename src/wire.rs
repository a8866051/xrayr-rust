//! Port of proxy/vless/encoding and Vision frame boundaries. Call after authentication.
use prost::Message;
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;
#[derive(Clone, PartialEq, Message)]
pub struct Addons {
    #[prost(string, tag = "1")]
    pub flow: String,
    #[prost(bytes, tag = "2")]
    pub seed: Vec<u8>,
}
#[derive(Debug, PartialEq)]
pub enum Target {
    Tcp(String, u16),
    Udp(String, u16),
    Mux,
    Reverse,
}
#[derive(Debug)]
pub struct Request {
    pub id: Uuid,
    pub addons: Addons,
    pub target: Target,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn take<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn field(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut b = vec![0; usize::from(take::<1>(r)?[0])];
    r.read_exact(&mut b)?;
    Ok(b)
}
pub fn request(r: &mut impl Read, allowed: impl FnOnce(Uuid) -> bool) -> io::Result<Request> {
    if take::<1>(r)? != [0] {
        return Err(invalid());
    }
    let id = Uuid::from_bytes(take(r)?);
    if !allowed(id) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let addons = Addons::decode(field(r)?.as_slice()).map_err(|_| invalid())?;
    let cmd = take::<1>(r)?[0];
    let target = match cmd {
        1 | 2 => {
            let port = u16::from_be_bytes(take(r)?);
            let name = match take::<1>(r)?[0] {
                1 => Ipv4Addr::from(take::<4>(r)?).to_string(),
                2 => String::from_utf8(field(r)?).map_err(|_| invalid())?,
                3 => Ipv6Addr::from(take::<16>(r)?).to_string(),
                _ => return Err(invalid()),
            };
            if name.is_empty() || name.contains('\0') {
                return Err(invalid());
            }
            if cmd == 1 {
                Target::Tcp(name, port)
            } else {
                Target::Udp(name, port)
            }
        }
        3 => Target::Mux,
        4 => Target::Reverse,
        _ => return Err(invalid()),
    };
    Ok(Request { id, addons, target })
}
#[derive(Default, Clone)]
pub struct OuterClose(Arc<AtomicBool>);
impl OuterClose {
    pub fn direct(&self) {
        self.0.store(true, Ordering::Release)
    }
    pub fn finish(
        &self,
        send_alert: impl FnOnce() -> io::Result<()>,
        close_socket: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let result = if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            send_alert()
        };
        result.and(close_socket())
    }
}
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Mode {
    Continue = 0,
    End = 1,
    Direct = 2,
}
pub struct Vision {
    first: Option<Uuid>,
    mode: Mode,
    close: OuterClose,
}
impl Vision {
    pub fn new(id: Uuid, close: OuterClose) -> Self {
        Self {
            first: Some(id),
            mode: Mode::Continue,
            close,
        }
    }
    fn transition(&mut self, m: Mode) {
        self.mode = m;
        if m == Mode::Direct {
            self.close.direct()
        }
    }
    pub fn read_frame(&mut self, r: &mut impl Read, out: &mut Vec<u8>) -> io::Result<Mode> {
        if self.mode != Mode::Continue {
            return Err(invalid());
        }
        if let Some(id) = self.first.take() {
            if take::<16>(r)? != *id.as_bytes() {
                return Err(invalid());
            }
        }
        let [c, a, b, x, y] = take(r)?;
        let mode = match c {
            0 => Mode::Continue,
            1 => Mode::End,
            2 => Mode::Direct,
            _ => return Err(invalid()),
        };
        out.resize(u16::from_be_bytes([a, b]) as usize, 0);
        r.read_exact(out)?;
        let skip = u16::from_be_bytes([x, y]) as u64;
        if io::copy(&mut r.take(skip), &mut io::sink())? != skip {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.transition(mode);
        Ok(mode)
    }
    pub fn write_frame(
        &mut self,
        w: &mut impl Write,
        content: &[u8],
        padding: &[u8],
        mode: Mode,
    ) -> io::Result<()> {
        if self.mode != Mode::Continue {
            return Err(invalid());
        }
        let len = |n| {
            u16::try_from(n)
                .map(u16::to_be_bytes)
                .map_err(|_| invalid())
        };
        let [a, b] = len(content.len())?;
        let [x, y] = len(padding.len())?;
        if let Some(id) = self.first.take() {
            w.write_all(id.as_bytes())?
        }
        w.write_all(&[mode as u8, a, b, x, y])?;
        w.write_all(content)?;
        w.write_all(padding)?;
        self.transition(mode);
        Ok(())
    }
}
