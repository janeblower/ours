use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use getrandom::SysRng;
use ml_kem::{DecapsulationKey768, KeyExport};
use rand_core::{Rng, UnwrapErr};
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Native,
    Xorpub,
    Random,
}
pub struct Config {
    pub mode: Mode,
    pub seconds: (u16, u16),
    pub resume: bool,
    pub keys: Vec<Vec<u8>>,
    pub padding: Padding,
}
#[derive(Default)]
pub struct Padding {
    lens: Vec<[u32; 3]>,
    gaps: Vec<[u32; 3]>,
}
pub fn choose(a: u32, b: u32) -> u32 {
    let (a, b) = (a.min(b), a.max(b));
    a + (UnwrapErr(SysRng).next_u64() % ((b - a) as u64 + 1)) as u32
}
impl Padding {
    fn parse(parts: &[&str]) -> Result<Self, String> {
        let mut s = Self::default();
        let mut total = 0;
        for (i, p) in parts.iter().enumerate() {
            let ns = p
                .split('-')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "invalid padding")?;
            let v: [u32; 3] = ns
                .try_into()
                .map_err(|_| "padding must contain probability-min-max")?;
            if v[0] > 100
                || v[1] > 65535
                || v[2] > 65535
                || (i == 0 && (v[0] != 100 || v[1] < 35 || v[2] < 35))
            {
                return Err("invalid padding bounds".into());
            }
            if i % 2 == 0 {
                total += v[1].max(v[2]);
                if total > 65553 {
                    return Err("padding exceeds 65553".into());
                }
                s.lens.push(v)
            } else {
                s.gaps.push(v)
            }
        }
        if total > 65553 {
            return Err("padding exceeds 65553".into());
        }
        Ok(s)
    }
    pub fn create(&self) -> (Vec<usize>, Vec<Duration>) {
        let defaults = [[100, 111, 1111], [50, 0, 3333]];
        let gaps = [[75, 0, 111]];
        let pick = |v: &[u32; 3]| {
            if choose(0, 100) <= v[0] {
                choose(v[1], v[2])
            } else {
                0
            }
        };
        (
            if self.lens.is_empty() {
                &defaults[..]
            } else {
                &self.lens
            }
            .iter()
            .map(|v| pick(v) as usize)
            .collect(),
            if self.lens.is_empty() {
                &gaps[..]
            } else {
                &self.gaps
            }
            .iter()
            .map(|v| Duration::from_millis(pick(v) as u64))
            .collect(),
        )
    }
}
impl Config {
    pub fn parse(text: &str, server: bool) -> Result<Option<Self>, String> {
        if text.is_empty() || text == "none" {
            return Ok(None);
        }
        let p: Vec<_> = text.split('.').collect();
        if p.len() < 4 || p[0] != "mlkem768x25519plus" {
            return Err("expected mlkem768x25519plus.mode.rtt.keys".into());
        }
        let mode = match p[1] {
            "native" => Mode::Native,
            "xorpub" => Mode::Xorpub,
            "random" => Mode::Random,
            _ => return Err("invalid encryption mode".into()),
        };
        let seconds = if server {
            let mut t = p[2].trim_end_matches('s').split('-');
            let a = t
                .next()
                .unwrap()
                .parse::<u16>()
                .map_err(|_| "invalid ticket lifetime")?;
            let b = t
                .next()
                .map(str::parse::<u16>)
                .transpose()
                .map_err(|_| "invalid ticket lifetime")?
                .unwrap_or(a);
            if t.next().is_some() || b < a {
                return Err("invalid ticket lifetime range".into());
            }
            (a, b)
        } else {
            if !["0rtt", "1rtt"].contains(&p[2]) {
                return Err("invalid RTT mode".into());
            }
            (0, 0)
        };
        let start = p[3..]
            .iter()
            .position(|p| p.len() >= 20)
            .map(|v| v + 3)
            .ok_or("missing encryption key")?;
        let padding = Padding::parse(&p[3..start])?;
        let keys = p[start..]
            .iter()
            .map(|p| {
                URL_SAFE_NO_PAD
                    .decode(p)
                    .map_err(|_| "invalid base64 key".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.len() > 16
            || keys
                .iter()
                .any(|k| !if server { [32, 64] } else { [32, 1184] }.contains(&k.len()))
        {
            return Err("invalid encryption key length/count".into());
        }
        Ok(Some(Self {
            mode,
            seconds,
            resume: p[2] == "0rtt",
            keys,
            padding,
        }))
    }
}
pub fn public(secret: &[u8]) -> Vec<u8> {
    if secret.len() == 32 {
        PublicKey::from(&StaticSecret::from(<[u8; 32]>::try_from(secret).unwrap()))
            .as_bytes()
            .to_vec()
    } else {
        DecapsulationKey768::from_seed(secret.try_into().unwrap())
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for key in &mut self.keys {
            key.zeroize();
        }
    }
}
