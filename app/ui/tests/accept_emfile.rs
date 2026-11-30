//! The Admin API out of descriptors: once they are back it answers again. Alone in its binary: it
//! lowers the process's descriptor limit.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

fn get(address: &str) -> io::Result<String> {
    let mut client = TcpStream::connect(address)?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    client.write_all(format!("GET / HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())?;
    let mut reply = [0; 8];
    client.read_exact(&mut reply)?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

#[test]
fn admin_api_survives_running_out_of_descriptors() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap().to_string();
    drop(free);
    let (started, listening) = std::sync::mpsc::channel();
    let server = address.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let _requests = ui::listen(&server, &[]).await.unwrap();
            started.send(()).unwrap();
            std::future::pending::<()>().await
        })
    });
    listening.recv().unwrap();
    assert_eq!(get(&address).unwrap(), "HTTP/1.1");

    let limit = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(512),
            maximum: limit.maximum,
        },
    )
    .unwrap();
    let mut held = Vec::new();
    while let Ok(fd) = rustix::io::dup(io::stderr()) {
        held.push(fd);
    }
    // One slot for the client: the server then has none to accept it with.
    held.pop();
    let waiting = TcpStream::connect(&address).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    drop(held);
    setrlimit(Resource::Nofile, limit).unwrap();
    drop(waiting);

    let reply = get(&address);
    assert_eq!(
        reply.as_deref().ok(),
        Some("HTTP/1.1"),
        "after the descriptors came back: {reply:?}"
    );
}
