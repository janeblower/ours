//! `generate` (`cmd/sing-box/cmd_generate*.go` in sing-box 1.14.4): UUIDs, random bytes, and the
//! X25519 key pairs of REALITY and WireGuard; the ML-DSA-65 key of REALITY as `xray mldsa65` makes it;
//! the argon2id hash of a password of `admin.users`; a self-signed TLS certificate.

use std::io::{BufRead, IsTerminal, Read, Write};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand_core::Rng;

use crate::cli::Flags;

pub fn run(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(
        args,
        &[("-m", "--months")],
        &[("", "--base64"), ("", "--hex")],
    )?;
    let (what, rest) = flags.positional.split_first().ok_or_else(|| "generate: say what\nusage: ours generate uuid|rand|reality-keypair|mldsa65-keypair|wg-keypair|tls-keypair|password-hash".to_string())?;
    let switches = flags.has("--base64") || flags.has("--hex");
    if flags.has("--base64") && flags.has("--hex") {
        return Err("give `--base64` or `--hex`, not both".to_string());
    }
    if what != "rand" && switches {
        return Err("--base64 and --hex are for `generate rand`".to_string());
    }
    if what != "tls-keypair" && flags.has("--months") {
        return Err("--months is for `generate tls-keypair`".to_string());
    }
    let none = |name: &str| {
        if rest.is_empty() {
            Ok(())
        } else {
            Err(format!("generate {name} takes no arguments"))
        }
    };
    match what.as_str() {
        "uuid" => {
            none("uuid")?;
            println!("{}", uuid(random()));
            Ok(())
        }
        "rand" => {
            let [length] = rest else {
                return Err("usage: ours generate rand <length> [--base64 | --hex]".to_string());
            };
            let length: usize = length
                .parse()
                .map_err(|_| format!("generate rand: not a length: {length}"))?;
            let mut bytes = vec![0; length];
            rand_core::UnwrapErr(getrandom::SysRng).fill_bytes(&mut bytes);
            if flags.has("--base64") {
                println!("{}", STANDARD.encode(&bytes));
            } else if flags.has("--hex") {
                println!(
                    "{}",
                    bytes
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                );
            } else {
                std::io::stdout()
                    .write_all(&bytes)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        }
        "reality-keypair" => {
            none("reality-keypair")?;
            let (private, public) = keypair();
            println!(
                "PrivateKey: {}\nPublicKey: {}",
                URL_SAFE_NO_PAD.encode(private),
                URL_SAFE_NO_PAD.encode(public)
            );
            Ok(())
        }
        #[cfg(feature = "tls")]
        "mldsa65-keypair" => {
            none("mldsa65-keypair")?;
            let seed = random::<32>();
            let verify = ours_tls13::keypair::mldsa65_public_key(&seed);
            println!(
                "Seed: {}\nVerify: {}",
                URL_SAFE_NO_PAD.encode(seed),
                URL_SAFE_NO_PAD.encode(verify)
            );
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        "mldsa65-keypair" => Err("mldsa65-keypair is not built in (feature `tls`)".to_string()),
        #[cfg(feature = "tls")]
        "tls-keypair" => {
            let [name] = rest else {
                return Err(
                    "usage: ours generate tls-keypair <server_name> [--months N]".to_string(),
                );
            };
            let months = match flags.value("--months") {
                None => 1,
                Some(text) => text
                    .parse::<u32>()
                    .ok()
                    .filter(|months| (1..=1200).contains(months))
                    .ok_or_else(|| format!("--months: `{text}`, expected 1 to 1200"))?,
            };
            let now = ours_clock::Clock::default().now();
            let generated =
                ours_tls13::keypair::generate_until(name, now, months_after(now, months))?;
            print!(
                "{}\n{}\n",
                pem("PRIVATE KEY", generated.key.secret_der()),
                pem("CERTIFICATE", &generated.certificate)
            );
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        "tls-keypair" => Err("tls-keypair is not built in (feature `tls`)".to_string()),
        "wg-keypair" => {
            none("wg-keypair")?;
            let (private, public) = keypair();
            println!(
                "PrivateKey: {}\nPublicKey: {}",
                STANDARD.encode(private),
                STANDARD.encode(public)
            );
            Ok(())
        }
        "password-hash" => {
            none("password-hash")?;
            println!("{}", password_hash(&password()?)?);
            Ok(())
        }
        other => Err(format!(
            "generate: unknown kind: {other}; available: uuid, rand, reality-keypair, mldsa65-keypair, wg-keypair, tls-keypair, password-hash"
        )),
    }
}

/// The password to hash: typed twice without echo at a terminal, otherwise the first line of stdin.
fn password() -> Result<String, String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let mut text = String::new();
        stdin
            .lock()
            .take(64 * 1024)
            .read_to_string(&mut text)
            .map_err(|error| format!("generate password-hash: read stdin: {error}"))?;
        let line = text.lines().next().unwrap_or_default();
        return match line.is_empty() {
            true => Err("generate password-hash: stdin holds no password".to_string()),
            false => Ok(line.to_string()),
        };
    }
    let first = prompt("Password: ")?;
    if first.is_empty() {
        return Err("generate password-hash: the password is empty".to_string());
    }
    if prompt("Repeat: ")? != first {
        return Err("generate password-hash: the passwords differ".to_string());
    }
    Ok(first)
}

/// A line typed at the terminal of stdin with its echo off.
fn prompt(question: &str) -> Result<String, String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    eprint!("{question}");
    let saved =
        tcgetattr(&stdin).map_err(|error| format!("generate password-hash: terminal: {error}"))?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&stdin, OptionalActions::Now, &quiet)
        .map_err(|error| format!("generate password-hash: terminal: {error}"))?;
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    let _ = tcsetattr(&stdin, OptionalActions::Now, &saved);
    eprintln!();
    read.map_err(|error| format!("generate password-hash: read the terminal: {error}"))?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// The PHC string of the argon2id hash of `password`, at the cost OWASP recommends:
/// 19 MiB, two passes, one lane.
fn password_hash(password: &str) -> Result<String, String> {
    use argon2::PasswordHasher;
    argon2::Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &random::<16>())
        .map(|hash| hash.to_string())
        .map_err(|error| format!("generate password-hash: {error}"))
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand_core::UnwrapErr(getrandom::SysRng).fill_bytes(&mut bytes);
    bytes
}

/// A version 4 UUID of 16 random bytes.
fn uuid(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// A private key clamped as `wgtypes.GeneratePrivateKey` clamps it, and its public key.
fn keypair() -> ([u8; 32], [u8; 32]) {
    let mut private = random::<32>();
    private[0] &= 248;
    private[31] = (private[31] & 127) | 64;
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
    (private, public.to_bytes())
}

/// `months` calendar months after `at`, a day past the month's end running into the next, as
/// Go's `AddDate` (and sing-box's `--months`) count.
#[cfg(feature = "tls")]
fn months_after(at: std::time::SystemTime, months: u32) -> std::time::SystemTime {
    let seconds = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (year, month, day) = ours_clock::civil_from_days((seconds / 86400) as i64);
    let month = i64::from(month) - 1 + i64::from(months);
    let days = ours_clock::days_from_civil(
        year + month.div_euclid(12),
        (month.rem_euclid(12) + 1) as u32,
        day,
    );
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(days as u64 * 86400 + seconds % 86400)
}

#[cfg(feature = "tls")]
fn pem(label: &str, der: &[u8]) -> String {
    let base64 = STANDARD.encode(der);
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tls")]
    #[test]
    fn months_run_past_the_end_of_a_short_one_as_go_counts() {
        let day = |year, month, day| {
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(
                    ours_clock::days_from_civil(year, month, day) as u64 * 86400 + 3600,
                )
        };
        assert_eq!(months_after(day(2026, 1, 31), 1), day(2026, 3, 3));
        assert_eq!(months_after(day(2026, 12, 15), 1), day(2027, 1, 15));
        assert_eq!(months_after(day(2026, 5, 1), 24), day(2028, 5, 1));
    }

    #[test]
    fn uuids_carry_version_and_variant() {
        assert_eq!(uuid([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(uuid([0; 16]), "00000000-0000-4000-8000-000000000000");
    }

    #[test]
    fn password_hashes_are_argon2id_the_configuration_takes() {
        use argon2::PasswordVerifier;
        let hash = password_hash("secret").unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
        ui::options::check_password_hash(&hash).unwrap();
        assert!(
            argon2::Argon2::default()
                .verify_password(b"secret", hash.as_str())
                .is_ok()
        );
        assert_ne!(password_hash("secret").unwrap(), hash, "salted");
    }

    #[test]
    fn private_keys_are_clamped() {
        let (private, _) = keypair();
        assert_eq!((private[0] & 7, private[31] & 0xc0), (0, 0x40));
    }
}
