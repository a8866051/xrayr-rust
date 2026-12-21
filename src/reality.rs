//! REALITY ClientHello authentication only. No TLS traffic keys or session handling.
use crate::config::{Reality, sid, version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{aead, hkdf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;
fn pull<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (h, t) = s.split_at_checked(n)?;
    *s = t;
    Some(h)
}
fn num(s: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(pull(s, 2)?.try_into().ok()?))
}
fn block<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = num(s)?;
    pull(s, n as usize)
}
fn small<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = pull(s, 1)?[0];
    pull(s, n as usize)
}
#[derive(Debug, PartialEq)]
pub struct Accepted {
    pub version: [u8; 3],
    pub offered_hybrid: bool,
}
pub fn authenticate(raw: &[u8], cfg: &Reality, now_ms: u64) -> Option<Accepted> {
    verify(raw, cfg, now_ms).map(|v| v.0)
}
pub(crate) fn verify(
    raw: &[u8],
    cfg: &Reality,
    now_ms: u64,
) -> Option<(Accepted, Zeroizing<[u8; 32]>)> {
    if raw.len() > 65535
        || raw.first() != Some(&1)
        || raw.len() < 71
        || u32::from_be_bytes([0, raw[1], raw[2], raw[3]]) as usize != raw.len() - 4
    {
        return None;
    }
    let mut s = &raw[4..];
    if num(&mut s)? != 0x303 {
        return None;
    }
    let random = pull(&mut s, 32)?;
    let mut ciphertext: [u8; 32] = small(&mut s)?.try_into().ok()?;
    block(&mut s)?;
    small(&mut s)?;
    let mut exts = block(&mut s)?;
    if !s.is_empty() {
        return None;
    }
    let (mut x, mut hybrid, mut tls13, mut sni) = (None, None, false, false);
    let mut seen = std::collections::HashSet::new();
    while !exts.is_empty() {
        let code = num(&mut exts)?;
        if !seen.insert(code) {
            return None;
        }
        let mut v = block(&mut exts)?;
        match code {
            0 => {
                let mut names = block(&mut v)?;
                if pull(&mut names, 1)? != [0] {
                    return None;
                }
                let name = std::str::from_utf8(block(&mut names)?).ok()?;
                sni = names.is_empty() && cfg.server_names.iter().any(|n| n == name)
            }
            43 => tls13 = small(&mut v)?.chunks_exact(2).any(|c| c == [3, 4]),
            51 => {
                let mut shares = block(&mut v)?;
                while !shares.is_empty() {
                    let group = num(&mut shares)?;
                    let data = block(&mut shares)?;
                    match (group, data.len()) {
                        (29, 32) => x = Some(data),
                        (4588, 1216) => hybrid = Some(&data[1184..]),
                        _ => {}
                    }
                }
            }
            _ => continue,
        }
        if !v.is_empty() {
            return None;
        }
    }
    if !tls13 || !sni {
        return None;
    }
    let mut private = Zeroizing::new([0u8; 32]);
    if URL_SAFE_NO_PAD
        .decode_slice(&cfg.private_key, &mut *private)
        .ok()?
        != 32
    {
        return None;
    }
    let peer: [u8; 32] = x.or(hybrid)?.try_into().ok()?;
    let shared = StaticSecret::from(*private).diffie_hellman(&PublicKey::from(peer));
    if !shared.was_contributory() {
        return None;
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]).extract(shared.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    prk.expand(&[b"REALITY"], hkdf::HKDF_SHA256)
        .ok()?
        .fill(&mut *key)
        .ok()?;
    let a = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &*key).ok()?);
    let mut aad = raw.to_vec();
    aad[39..71].fill(0);
    let plain = a
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(&random[20..]).ok()?,
            aead::Aad::from(aad),
            &mut ciphertext,
        )
        .ok()?;
    let ver: [u8; 3] = plain[..3].try_into().ok()?;
    let time = u32::from_be_bytes(plain[4..8].try_into().ok()?) as u64 * 1000;
    if let Some(min) = cfg.min_client_ver.as_deref().filter(|s| !s.is_empty()) {
        if ver < version(min)? {
            return None;
        }
    }
    if let Some(max) = cfg.max_client_ver.as_deref().filter(|s| !s.is_empty()) {
        if ver > version(max)? {
            return None;
        }
    }
    if cfg.max_time_diff != 0 && now_ms.abs_diff(time) > cfg.max_time_diff {
        return None;
    }
    if !cfg
        .short_ids
        .iter()
        .any(|s| sid(s).is_some_and(|b| b == plain[8..]))
    {
        return None;
    }
    Some((
        Accepted {
            version: ver,
            offered_hybrid: hybrid.is_some(),
        },
        key,
    ))
}
