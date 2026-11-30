//! Basic authentication of the HTTP inbound: any `Proxy-Authorization` value is parsed without
//! panicking, what parses is what `basic` writes for it, and only a configured user passes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_codec::types::User;
use ours_proto::http::{Authenticator, basic, parse_basic};

fuzz_target!(|data: &[u8]| {
    let Some((&split, data)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    let at = text.floor_char_boundary(usize::from(split).min(text.len()));
    let (user, pass) = text.split_at(at);
    let user = user.replace(':', "");

    let auth = Authenticator::new(&[User {
        username: user.clone(),
        password: pass.to_string(),
    }]);
    let value = basic(&user, pass);
    assert_eq!(parse_basic(&value), Some((user.clone(), pass.to_string())));
    assert_eq!(auth.check(&value), Some(user.as_str()));
    assert!(auth.verify(&user, pass));
    assert!(!auth.verify(&user, &format!("{pass}x")));

    match parse_basic(&text) {
        Some((name, secret)) => {
            assert_eq!(
                parse_basic(&basic(&name, &secret)),
                Some((name.clone(), secret.clone()))
            );
            assert_eq!(auth.check(&text).is_some(), name == user && secret == pass);
        }
        None => assert!(auth.check(&text).is_none()),
    }
});
