//! The `awg` block: AmneziaWG's parameters, for this implementation's wire and timers and for
//! the amneziawg kernel module. Zero or absent is what plain WireGuard does, as upstream reads
//! it; the checks are amneziawg-go's.

use std::sync::Arc;

use ours_net_info::wireguard::Awg as KernelAwg;
use ours_wireguard::awg::{Awg, Params, Signature};
use ours_wireguard::device::Timings;
use ours_wireguard::ext::Wire;
use ours_wireguard::range::Range;

use crate::options::{self, AwgOptions};

/// What the block asks of userspace and of the kernel module.
#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    /// `None` when datagrams are plain WireGuard's.
    pub params: Option<Params>,
    pub timings: Timings,
    /// What the kernel module is given; `None` when it is all zero.
    pub kernel: Option<KernelAwg>,
    /// Why the kernel module cannot do what the block asks, if it cannot.
    pub obstacle: Option<String>,
}

impl Parsed {
    /// The wire the parameters ask for; `None` is plain WireGuard's.
    pub fn wire(&self) -> Result<Option<Arc<dyn Wire>>, String> {
        let Some(params) = &self.params else {
            return Ok(None);
        };
        Ok(Some(Arc::new(
            Awg::new(params.clone()).map_err(|error| format!("awg: {error}"))?,
        )))
    }
}

/// A range; zero is unset.
pub fn range(name: &str, value: &options::Range) -> Result<Option<Range>, String> {
    Ok(Range::parse(&value.0)
        .map_err(|error| format!("{name}: {error}"))?
        .filter(|range| *range != Range::one(0)))
}

fn key(text: &str) -> Result<Option<[u8; 32]>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let key = if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex digits")
        })
    } else {
        ours_wireguard::keys::decode(text)
            .map_err(|error| format!("awg.header_protection_key: {error}"))?
    };
    Ok(Some(key).filter(|key| *key != [0; 32]))
}

/// A range the kernel module holds in 16 bits.
fn narrow(name: &str, range: Option<Range>, obstacle: &mut Option<String>) -> Option<(u16, u16)> {
    let range = range?;
    match (u16::try_from(range.first), u16::try_from(range.last)) {
        (Ok(first), Ok(last)) => Some((first, last)),
        _ => {
            obstacle.get_or_insert_with(|| {
                format!("awg.{name}: the amneziawg kernel module takes at most 65535")
            });
            None
        }
    }
}

pub fn parse(options: Option<&AwgOptions>) -> Result<Parsed, String> {
    let Some(options) = options else {
        return Ok(Parsed::default());
    };
    let headers = [
        ("h1", &options.h1),
        ("h2", &options.h2),
        ("h3", &options.h3),
        ("h4", &options.h4),
    ]
    .map(|(name, value)| range(&format!("awg.{name}"), value));
    let [h1, h2, h3, h4] = headers;
    let headers = [h1?, h2?, h3?, h4?];
    let specs = [
        &options.i1,
        &options.i2,
        &options.i3,
        &options.i4,
        &options.i5,
    ];
    let mut signatures: [Option<Signature>; 5] = Default::default();
    for (index, spec) in specs.iter().enumerate() {
        signatures[index] =
            Signature::parse(spec).map_err(|error| format!("awg.i{}: {error}", index + 1))?;
    }
    let header_key = key(&options.header_protection_key)?;
    let content_padding = range(
        "awg.content_padding_addition",
        &options.content_padding_addition,
    )?;
    let timing = |name: &str, value: &options::Range| range(&format!("awg.{name}"), value);
    let rekey_after = timing("rekey_after_time", &options.rekey_after_time)?;
    let rekey_timeout = timing("rekey_timeout", &options.rekey_timeout)?;
    let reject_after = timing("reject_after_time", &options.reject_after_time)?;
    let keepalive = timing("keepalive_timeout", &options.keepalive_timeout)?;
    let max_attempts = timing("max_handshake_attempts", &options.max_handshake_attempts)?;

    let defaults = Params::default();
    let params = Params {
        junk_count: options.jc.into(),
        junk_min: options.jmin.into(),
        junk_max: options.jmax.into(),
        prefix: [options.s1, options.s2, options.s3, options.s4].map(usize::from),
        headers: std::array::from_fn(|index| headers[index].unwrap_or(defaults.headers[index])),
        signatures,
        header_key,
        content_padding,
        random_trailers: options.random_trailers,
        disable_cookies: options.disable_cookies,
    };
    params.check().map_err(|error| format!("awg: {error}"))?;
    let base = Timings::default();
    let timings = Timings {
        rekey_after: rekey_after.unwrap_or(base.rekey_after),
        rekey_timeout: rekey_timeout.unwrap_or(base.rekey_timeout),
        reject_after: reject_after.unwrap_or(base.reject_after),
        keepalive: keepalive.unwrap_or(base.keepalive),
        max_attempts: max_attempts.unwrap_or(base.max_attempts),
    };

    let mut obstacle = specs.iter().enumerate().find_map(|(index, spec)| {
        Signature::kernel_refusal(spec).map(|refusal| format!("awg.i{}: {refusal}", index + 1))
    });
    let nonzero = |value: u16| Some(value).filter(|value| *value != 0);
    let spec = |value: &String| Some(value.trim().to_string()).filter(|value| !value.is_empty());
    let flag = |value: bool| value.then_some(1);
    let kernel = KernelAwg {
        jc: nonzero(options.jc),
        jmin: nonzero(options.jmin),
        jmax: nonzero(options.jmax),
        s1: nonzero(options.s1),
        s2: nonzero(options.s2),
        s3: nonzero(options.s3),
        s4: nonzero(options.s4),
        h: headers.map(|range| range.map(|range| (range.first, range.last))),
        i: specs.map(spec),
        header_protection_key: header_key,
        content_padding_addition: narrow(
            "content_padding_addition",
            content_padding,
            &mut obstacle,
        ),
        rekey_after_time: narrow("rekey_after_time", rekey_after, &mut obstacle),
        rekey_timeout: narrow("rekey_timeout", rekey_timeout, &mut obstacle),
        reject_after_time: narrow("reject_after_time", reject_after, &mut obstacle),
        keepalive_timeout: narrow("keepalive_timeout", keepalive, &mut obstacle),
        max_handshake_attempts: narrow("max_handshake_attempts", max_attempts, &mut obstacle),
        random_trailers: flag(options.random_trailers),
        disable_cookies: flag(options.disable_cookies),
    };
    Ok(Parsed {
        params: Some(params).filter(|params| !params.is_plain()),
        timings,
        kernel: Some(kernel).filter(|kernel| *kernel != KernelAwg::default()),
        obstacle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Range as Text;

    #[test]
    fn zero_is_plain_and_ranges_are_checked() {
        assert_eq!(parse(Some(&AwgOptions::default())), Ok(Parsed::default()));
        let options = AwgOptions {
            jc: 4,
            jmin: 40,
            jmax: 70,
            h1: Text("5".into()),
            h4: Text("100-200".into()),
            i1: "<b 0x01>".into(),
            ..AwgOptions::default()
        };
        let parsed = parse(Some(&options)).unwrap();
        let kernel = parsed.kernel.unwrap();
        assert_eq!(kernel.h, [Some((5, 5)), None, None, Some((100, 200))]);
        assert_eq!(
            (kernel.jc, kernel.i[0].as_deref()),
            (Some(4), Some("<b 0x01>"))
        );
        let params = parsed.params.unwrap();
        assert_eq!(
            params.headers,
            [
                Range::one(5),
                Range::one(2),
                Range::one(3),
                Range {
                    first: 100,
                    last: 200
                }
            ]
        );
        assert_eq!(parsed.obstacle, None);
        assert!(
            parse(Some(&AwgOptions {
                h2: Text("9-3".into()),
                ..AwgOptions::default()
            }))
            .is_err()
        );
        assert!(
            parse(Some(&AwgOptions {
                jmin: 9,
                jmax: 3,
                ..AwgOptions::default()
            }))
            .is_err()
        );
        assert!(
            parse(Some(&AwgOptions {
                h1: Text("1-2".into()),
                ..AwgOptions::default()
            }))
            .is_err(),
            "h1 overlaps the default h2"
        );
    }

    #[test]
    fn a_signature_too_long_to_send_names_its_field() {
        let options = AwgOptions {
            i3: "<rc 9000000000000000>".into(),
            ..AwgOptions::default()
        };
        let error = parse(Some(&options)).unwrap_err();
        assert!(error.starts_with("awg.i3: "), "{error}");
    }

    #[test]
    fn what_the_kernel_module_lacks_is_an_obstacle() {
        let options = AwgOptions {
            i2: "<b 0x01><dz 2>".into(),
            ..AwgOptions::default()
        };
        assert!(
            parse(Some(&options))
                .unwrap()
                .obstacle
                .unwrap()
                .starts_with("awg.i2:")
        );
        let options = AwgOptions {
            rekey_after_time: Text("100-70000".into()),
            ..AwgOptions::default()
        };
        let parsed = parse(Some(&options)).unwrap();
        assert!(
            parsed
                .obstacle
                .unwrap()
                .starts_with("awg.rekey_after_time:")
        );
        assert_eq!(
            parsed.timings.rekey_after,
            Range {
                first: 100,
                last: 70000
            }
        );
        assert_eq!(parsed.params, None, "timers alone leave the wire plain");
    }

    #[test]
    fn the_header_protection_key_is_base64_or_hex() {
        let hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let base64 = ours_wireguard::keys::encode(&std::array::from_fn(|index| index as u8 + 1));
        let short = AwgOptions {
            s1: 12,
            s2: 12,
            s3: 12,
            s4: 11,
            ..AwgOptions::default()
        };
        for text in [hex.to_string(), base64] {
            let options = AwgOptions {
                header_protection_key: text,
                s4: 12,
                ..short.clone()
            };
            assert_eq!(
                parse(Some(&options)).unwrap().params.unwrap().header_key,
                Some(std::array::from_fn(|index| index as u8 + 1))
            );
            assert!(
                parse(Some(&AwgOptions { s4: 11, ..options })).is_err(),
                "s4 below the nonce"
            );
        }
    }
}
