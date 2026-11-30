//! Self-signed certificates, as sing-box's `GenerateKeyPair` makes for a server with `insecure`
//! and no certificate: for the name the client asked for, valid from an hour ago for an hour.
//! The key is ECDSA P-256 rather than Go's RSA 2048, which is too slow to make per name.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const HOUR: Duration = Duration::from_secs(3600);

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub struct Generated {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    pub expires: SystemTime,
}

pub fn generate(server_name: &str, now: SystemTime) -> Result<Generated, String> {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
        .map_err(|_| "generate key")?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random)
        .map_err(|_| "load key")?;
    let mut serial = [0u8; 16];
    random.fill(&mut serial).map_err(|_| "random serial")?;
    serial[0] &= 0x7f;
    let expires = now + HOUR;
    let tbs = tbs(
        &serial,
        server_name,
        now - HOUR,
        expires,
        pair.public_key().as_ref(),
    );
    let signature = pair.sign(&random, &tbs).map_err(|_| "sign certificate")?;
    let certificate = sequence(&[
        &tbs,
        &algorithm(OID_ECDSA_SHA256),
        &bit_string(signature.as_ref()),
    ]);
    Ok(Generated {
        certificate: CertificateDer::from(certificate),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        expires,
    })
}

fn tbs(
    serial: &[u8],
    server_name: &str,
    not_before: SystemTime,
    not_after: SystemTime,
    public_key: &[u8],
) -> Vec<u8> {
    let name = sequence(&[&set(&[&sequence(&[
        &oid(OID_COMMON_NAME),
        &tlv(0x0c, server_name.as_bytes()),
    ])])]);
    let spki = sequence(&[
        &sequence(&[&oid(OID_EC_PUBLIC_KEY), &oid(OID_P256)]),
        &bit_string(public_key),
    ]);
    // digitalSignature and keyEncipherment.
    let key_usage = extension(OID_KEY_USAGE, true, &tlv(0x03, &[0x05, 0xa0]));
    let ext_key_usage = extension(
        OID_EXT_KEY_USAGE,
        false,
        &sequence(&[&oid(OID_SERVER_AUTH)]),
    );
    let basic_constraints = extension(OID_BASIC_CONSTRAINTS, true, &sequence(&[]));
    let mut extensions = vec![key_usage, ext_key_usage, basic_constraints];
    if !server_name.is_empty() {
        extensions.push(extension(
            OID_SUBJECT_ALT_NAME,
            false,
            &sequence(&[&tlv(0x82, server_name.as_bytes())]),
        ));
    }
    let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    sequence(&[
        &tlv(0xa0, &tlv(0x02, &[2])),
        &tlv(0x02, serial),
        &algorithm(OID_ECDSA_SHA256),
        &name,
        &sequence(&[&time(not_before), &time(not_after)]),
        &name,
        &spki,
        &tlv(0xa3, &sequence(&extensions)),
    ])
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        sequence(&[&oid(id), &tlv(0x01, &[0xff]), &tlv(0x04, value)])
    } else {
        sequence(&[&oid(id), &tlv(0x04, value)])
    }
}

fn algorithm(id: &[u8]) -> Vec<u8> {
    sequence(&[&oid(id)])
}

fn oid(id: &[u8]) -> Vec<u8> {
    tlv(0x06, id)
}

fn bit_string(bits: &[u8]) -> Vec<u8> {
    let mut content = vec![0];
    content.extend_from_slice(bits);
    tlv(0x03, &content)
}

fn sequence(items: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

fn set(items: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &items.concat())
}

/// UTCTime before 2050, GeneralizedTime from then on, as RFC 5280 has it.
fn time(at: SystemTime) -> Vec<u8> {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (year, month, day) = civil(seconds / 86400);
    let clock = seconds % 86400;
    let rest = format!(
        "{month:02}{day:02}{:02}{:02}{:02}Z",
        clock / 3600,
        clock / 60 % 60,
        clock % 60
    );
    if year < 2050 {
        tlv(0x17, format!("{:02}{rest}", year % 100).as_bytes())
    } else {
        tlv(0x18, format!("{year:04}{rest}").as_bytes())
    }
}

/// The date `days` after 1970-01-01 (Howard Hinnant's `civil_from_days`).
pub(crate) fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

/// The ML-DSA-65 public key of a REALITY server's `mldsa65_seed`, which its clients take as
/// `mldsa65_verify`: what `xray mldsa65 -i` prints, before base64url.
pub fn mldsa65_public_key(seed: &[u8; 32]) -> Vec<u8> {
    crate::reality::mldsa65_key(seed)
        .verifying_key()
        .encode()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(11016), (2000, 2, 29));
        assert_eq!(civil(20760), (2026, 11, 3));
    }

    #[test]
    fn times_switch_encoding_in_2050() {
        let at = UNIX_EPOCH + Duration::from_secs(1_793_664_000 + 3723);
        assert_eq!(time(at), tlv(0x17, b"261103010203Z"));
        let later = UNIX_EPOCH + Duration::from_secs(2_524_608_000);
        assert_eq!(time(later), tlv(0x18, b"20500101000000Z"));
    }

    #[test]
    fn generated_certificate_verifies_for_its_name() {
        let now = SystemTime::now();
        let generated = generate("example.com", now).unwrap();
        let leaf = webpki::EndEntityCert::try_from(&generated.certificate).unwrap();
        let name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        leaf.verify_is_valid_for_subject_name(&name).unwrap();
        let other = rustls::pki_types::ServerName::try_from("example.org").unwrap();
        assert!(leaf.verify_is_valid_for_subject_name(&other).is_err());
        let anchor = webpki::anchor_from_trusted_cert(&generated.certificate).unwrap();
        assert!(!anchor.subject_public_key_info.is_empty());
    }
}
