//! The fingerprints sing-box 1.14.4 names (`uTLSClientHelloID`), as metacubex/utls v1.8.7 spells
//! them in `u_parrots.go`: Chrome 133 (and 131 for `randomized`), Edge 85, iOS 14 and QQ 11.1.
//! Firefox is 148 and Safari 26.3, with the post-quantum key share, as Xray's uTLS has them:
//! sing-box's Firefox 120 and Safari 16.0 offer X25519 alone, which an Xray REALITY server
//! refuses, and are years out of date. 360 7.5 and
//! Android 11 OkHttp offer TLS 1.2 alone, which this client does not speak.

use super::hello::Ext::*;
use super::hello::{GREASE, Preset};
use super::kx::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};

const H2_HTTP11: &[&[u8]] = &[b"h2", b"http/1.1"];

const BORING_CIPHERS: &[u16] = &[
    GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];
const BORING_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const APPLE_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const APPLE_GROUPS: &[u16] = &[GREASE, X25519, SECP256R1, SECP384R1, 0x0019];
const LEGACY_VERSIONS: &[u16] = &[GREASE, 0x0304, 0x0303, 0x0302, 0x0301];
const BROTLI: &[u16] = &[2];
const ZLIB: &[u16] = &[1];
const HKDF_SHA256: u16 = 1;
const AES_128_GCM: u16 = 1;
const CHACHA20_POLY1305: u16 = 3;

/// What each browser sends as its `User-Agent`, on the platform it runs on here. Chrome since
/// its user-agent reduction, and Edge 85, which Microsoft built for x86-64 Linux alone, name
/// x86-64 on any Linux; Firefox names the machine's architecture; Safari and QQ Browser do not
/// run on Linux and name their own platforms.
pub(crate) const CHROME_133_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";
const CHROME_131_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const FIREFOX_AGENT: &str = if cfg!(target_arch = "aarch64") {
    "Mozilla/5.0 (X11; Linux aarch64; rv:148.0) Gecko/20100101 Firefox/148.0"
} else {
    "Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0"
};
const EDGE_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/85.0.4183.83 Safari/537.36 Edg/85.0.564.41";
const SAFARI_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Safari/605.1.15";
const IOS_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 14_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Mobile/15E148 Safari/604.1";
const QQ_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/94.0.4606.71 Safari/537.36 Core/1.94.172.400 QQBrowser/11.1.5140.400";

pub static CHROME: Preset = Preset {
    ciphers: BORING_CIPHERS,
    extensions: &CHROME_EXTENSIONS,
    shuffle: true,
    alpn: H2_HTTP11,
    client: "Chrome",
    reuse_x25519: false,
    user_agent: CHROME_133_AGENT,
};

/// Chrome 131 and 132: Chrome 133 with the ALPS codepoint it replaced.
pub static CHROME_131: Preset = Preset {
    ciphers: BORING_CIPHERS,
    extensions: &{
        let mut extensions = CHROME_EXTENSIONS;
        extensions[15] = ApplicationSettings(17513);
        extensions
    },
    shuffle: true,
    alpn: H2_HTTP11,
    client: "Chrome",
    reuse_x25519: false,
    user_agent: CHROME_131_AGENT,
};

const CHROME_EXTENSIONS: [super::hello::Ext; 18] = [
    Grease,
    ServerName,
    ExtendedMasterSecret,
    RenegotiationInfo,
    SupportedGroups(&[GREASE, X25519MLKEM768, X25519, SECP256R1, SECP384R1]),
    PointFormats,
    SessionTicket,
    Alpn,
    StatusRequest,
    SignatureAlgorithms(BORING_SIGNATURES),
    SignedCertificateTimestamp,
    KeyShare(&[GREASE, X25519MLKEM768, X25519]),
    PskModes,
    SupportedVersions(&[GREASE, 0x0304, 0x0303]),
    CompressCertificate(BROTLI),
    ApplicationSettings(17613),
    GreaseEch(&[(HKDF_SHA256, AES_128_GCM)], &[128, 160, 192, 224]),
    Grease,
];

pub static FIREFOX: Preset = Preset {
    ciphers: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        SupportedGroups(&[
            X25519MLKEM768,
            X25519,
            SECP256R1,
            SECP384R1,
            0x0019,
            0x0100,
            0x0101,
        ]),
        PointFormats,
        Alpn,
        StatusRequest,
        DelegatedCredentials(&[0x0403, 0x0503, 0x0603, 0x0203]),
        SignedCertificateTimestamp,
        KeyShare(&[X25519MLKEM768, X25519, SECP256R1]),
        SupportedVersions(&[0x0304, 0x0303]),
        SignatureAlgorithms(&[
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ]),
        RecordSizeLimit(0x4001),
        CompressCertificate(&[1, 2, 3]),
        GreaseEch(
            &[(HKDF_SHA256, AES_128_GCM), (HKDF_SHA256, CHACHA20_POLY1305)],
            &[223],
        ),
    ],
    shuffle: false,
    alpn: H2_HTTP11,
    client: "Firefox",
    reuse_x25519: true,
    user_agent: FIREFOX_AGENT,
};

pub static EDGE: Preset = Preset {
    ciphers: BORING_CIPHERS,
    extensions: &[
        Grease,
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        SupportedGroups(&[GREASE, X25519, SECP256R1, SECP384R1]),
        PointFormats,
        SessionTicket,
        Alpn,
        StatusRequest,
        SignatureAlgorithms(BORING_SIGNATURES),
        SignedCertificateTimestamp,
        KeyShare(&[GREASE, X25519]),
        PskModes,
        SupportedVersions(LEGACY_VERSIONS),
        CompressCertificate(BROTLI),
        Grease,
        Padding,
    ],
    shuffle: false,
    alpn: H2_HTTP11,
    client: "Edge",
    reuse_x25519: false,
    user_agent: EDGE_AGENT,
};

pub static SAFARI: Preset = Preset {
    ciphers: &[
        GREASE, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Grease,
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        SupportedGroups(&[GREASE, X25519MLKEM768, X25519, SECP256R1, SECP384R1, 0x0019]),
        PointFormats,
        Alpn,
        StatusRequest,
        SignatureAlgorithms(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        SignedCertificateTimestamp,
        KeyShare(&[GREASE, X25519MLKEM768, X25519]),
        PskModes,
        SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        CompressCertificate(ZLIB),
        Grease,
    ],
    shuffle: false,
    alpn: H2_HTTP11,
    client: "Safari",
    reuse_x25519: false,
    user_agent: SAFARI_AGENT,
};

pub static IOS: Preset = Preset {
    ciphers: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
        0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c,
        0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Grease,
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        SupportedGroups(APPLE_GROUPS),
        PointFormats,
        Alpn,
        StatusRequest,
        SignatureAlgorithms(APPLE_SIGNATURES),
        SignedCertificateTimestamp,
        KeyShare(&[GREASE, X25519]),
        PskModes,
        SupportedVersions(LEGACY_VERSIONS),
        Grease,
        Padding,
    ],
    shuffle: false,
    alpn: H2_HTTP11,
    client: "iOS",
    reuse_x25519: false,
    user_agent: IOS_AGENT,
};

pub static QQ: Preset = Preset {
    ciphers: BORING_CIPHERS,
    extensions: &[
        Grease,
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        SupportedGroups(&[GREASE, X25519, SECP256R1, SECP384R1]),
        PointFormats,
        SessionTicket,
        Alpn,
        StatusRequest,
        SignatureAlgorithms(BORING_SIGNATURES),
        SignedCertificateTimestamp,
        KeyShare(&[GREASE, X25519]),
        PskModes,
        SupportedVersions(LEGACY_VERSIONS),
        CompressCertificate(BROTLI),
        ApplicationSettings(17513),
        Grease,
        Padding,
    ],
    shuffle: false,
    alpn: H2_HTTP11,
    client: "QQ",
    reuse_x25519: false,
    user_agent: QQ_AGENT,
};

/// The preset sing-box's `uTLSClientHelloID` names; `random` is one of the modern browsers and
/// `randomized` one of the Chromes, each picked once per process.
///
/// `randomized` draws from real Chromes only: a hello whose set of ciphers or extensions no
/// browser sends, or which changes from one connection to the next, is told apart by that alone.
/// The order of extensions and the random values still change per connection, as in Chrome.
pub fn by_name(name: &str) -> Result<&'static Preset, String> {
    static RANDOM: std::sync::OnceLock<&'static Preset> = std::sync::OnceLock::new();
    static RANDOMIZED: std::sync::OnceLock<&'static Preset> = std::sync::OnceLock::new();
    match name {
        ""
        | "chrome"
        | "chrome_psk"
        | "chrome_psk_shuffle"
        | "chrome_padding_psk_shuffle"
        | "chrome_pq"
        | "chrome_pq_psk" => Ok(&CHROME),
        "firefox" => Ok(&FIREFOX),
        "edge" => Ok(&EDGE),
        "safari" => Ok(&SAFARI),
        "ios" => Ok(&IOS),
        "qq" => Ok(&QQ),
        "random" => Ok(RANDOM.get_or_init(|| {
            let modern: [&'static Preset; 5] = [&CHROME, &FIREFOX, &EDGE, &SAFARI, &IOS];
            modern[(rand_core::Rng::next_u32(&mut rand_core::UnwrapErr(getrandom::SysRng)) % 5)
                as usize]
        })),
        "360" | "android" => Err(format!(
            "uTLS fingerprint {name} offers TLS 1.2 only, which is not supported"
        )),
        "randomized" => Ok(RANDOMIZED.get_or_init(|| {
            let chromes: [&'static Preset; 2] = [&CHROME, &CHROME_131];
            chromes[(rand_core::Rng::next_u32(&mut rand_core::UnwrapErr(getrandom::SysRng)) % 2)
                as usize]
        })),
        _ => Err(format!("unknown uTLS fingerprint: {name}")),
    }
}
