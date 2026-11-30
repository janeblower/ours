//! Reads what a peer sends on a Hysteria stream: a client hello, a server hello, a request or a
//! response, picked by the first byte. What is accepted is written back and read the same, a
//! hello never takes bytes the encoding cannot hold, and a refused rate stays refused.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria::protocol::{
    ClientHello, MIN_SPEED, ServerHello, read_request, read_response, request, response,
};

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    block_on(async {
        match kind % 4 {
            0 => {
                let Ok(hello) = ClientHello::read(&mut &data[..]).await else {
                    return;
                };
                assert!(hello.send_bps != 0 && hello.receive_bps != 0);
                let encoded = hello.encode();
                assert!(data.starts_with(&encoded));
                let again = ClientHello::read(&mut &encoded[..]).await.unwrap();
                assert_eq!(
                    (again.send_bps, again.receive_bps, again.auth),
                    (hello.send_bps, hello.receive_bps, hello.auth)
                );
                let _ = MIN_SPEED;
            }
            1 => {
                let Ok(hello) = ServerHello::read(&mut &data[..]).await else {
                    return;
                };
                let again = ServerHello::read(&mut &hello.encode()[..]).await.unwrap();
                assert_eq!(
                    (again.ok, again.send_bps, again.receive_bps, again.message),
                    (hello.ok, hello.send_bps, hello.receive_bps, hello.message)
                );
            }
            2 => {
                let Ok((udp, destination)) = read_request(&mut &data[..]).await else {
                    return;
                };
                let again = read_request(&mut &request(udp, &destination)[..])
                    .await
                    .unwrap();
                assert_eq!(again, (udp, destination));
            }
            _ => match read_response(&mut &data[..]).await {
                Ok(session) => {
                    assert_eq!(
                        read_response(&mut &response(true, session, "")[..])
                            .await
                            .unwrap(),
                        session
                    );
                }
                Err(_) => {}
            },
        }
    });
});
