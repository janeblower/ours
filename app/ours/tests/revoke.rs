//! A reload that removes a user or changes the user's key ends what the user has open, on every
//! protocol: the connections, and the sessions that would let new ones in. The other users of the
//! same inbounds notice nothing.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(20);
/// How long a connection that must not work is given to answer.
const REFUSED: Duration = Duration::from_secs(3);

struct User {
    name: &'static str,
    password: &'static str,
    uuid: &'static str,
    /// A Shadowsocks 2022 key.
    key: &'static str,
}

const ALICE: User = User {
    name: "alice",
    password: "alice-secret",
    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811",
    key: "qy/172bxofI6z6QyNVcOxQ==",
};
const ALICE_REKEYED: User = User {
    name: "alice",
    password: "alice-changed",
    uuid: "0f5a7d0e-0d4c-4a59-9d2b-3c3b1f0a7e55",
    key: "AAECAwQFBgcICQoLDA0ODw==",
};
const BOB: User = User {
    name: "bob",
    password: "bob-secret",
    uuid: "6f1e5c2e-9a6e-4d1f-9a1b-1c2d3e4f5a6b",
    key: "EBESExQVFhcYGRobHB0eHw==",
};

const SERVER_KEY: &str = "dPbOJ32Gm1iOmcGttUzeBQ==";

/// One way in: the protocol block on both sides, and whether it carries
/// UDP. `{port}` is the server's port and `{users}` the list of its users.
struct Case {
    name: &'static str,
    inbound: &'static str,
    user: fn(&User) -> String,
    outbound: fn(&User) -> String,
    udp: bool,
}

fn password(user: &User) -> String {
    format!("{{name: {}, password: {}}}", user.name, user.password)
}

fn account(user: &User) -> String {
    format!("{{username: {}, password: {}}}", user.name, user.password)
}

fn uuid(user: &User) -> String {
    format!("{{name: {}, uuid: {}}}", user.name, user.uuid)
}

const CLIENT_TLS: &str = "tls: {sni: localhost, insecure: true}";

const CASES: &[Case] = &[
    Case {
        name: "hysteria",
        inbound: "hysteria: {listen: '127.0.0.1:{port}', up_mbps: 100, down_mbps: 100, users: {users}, {tls}}",
        user: |user| format!("{{name: {}, auth_str: {}}}", user.name, user.password),
        outbound: |user| {
            format!(
                "hysteria: {{server: '127.0.0.1:{{port}}', up_mbps: 100, down_mbps: 100, auth_str: {}, {CLIENT_TLS}}}",
                user.password
            )
        },
        udp: true,
    },
    Case {
        name: "hysteria2",
        inbound: "hysteria2: {listen: '127.0.0.1:{port}', users: {users}, {tls}}",
        user: password,
        outbound: |user| {
            format!(
                "hysteria2: {{server: '127.0.0.1:{{port}}', password: {}, {CLIENT_TLS}}}",
                user.password
            )
        },
        udp: true,
    },
    Case {
        name: "tuic",
        inbound: "tuic: {listen: '127.0.0.1:{port}', users: {users}, {tls}}",
        user: |user| {
            format!(
                "{{name: {}, uuid: {}, password: {}}}",
                user.name, user.uuid, user.password
            )
        },
        outbound: |user| {
            format!(
                "tuic: {{server: '127.0.0.1:{{port}}', uuid: {}, password: {}, {CLIENT_TLS}}}",
                user.uuid, user.password
            )
        },
        udp: true,
    },
    Case {
        name: "vless",
        inbound: "vless: {listen: '127.0.0.1:{port}', users: {users}}",
        user: uuid,
        outbound: |user| {
            format!(
                "vless: {{server: '127.0.0.1:{{port}}', uuid: {}}}",
                user.uuid
            )
        },
        udp: true,
    },
    Case {
        name: "vless-smux",
        inbound: "vless: {listen: '127.0.0.1:{port}', users: {users}, mux: {}}",
        user: uuid,
        outbound: |user| {
            format!(
                "vless: {{server: '127.0.0.1:{{port}}', uuid: {}, mux: {{smux: {{max_connections: 1}}}}}}",
                user.uuid
            )
        },
        udp: true,
    },
    Case {
        name: "vless-xray",
        inbound: "vless: {listen: '127.0.0.1:{port}', users: {users}}",
        user: uuid,
        outbound: |user| {
            format!(
                "vless: {{server: '127.0.0.1:{{port}}', uuid: {}, mux: {{xray: {{concurrency: 8}}}}}}",
                user.uuid
            )
        },
        udp: true,
    },
    Case {
        name: "vless-h3",
        inbound: "vless: {listen: '127.0.0.1:{port}', users: {users}, {h3}, transport: {xhttp: {path: /x}}}",
        user: uuid,
        outbound: |user| {
            format!(
                "vless: {{server: '127.0.0.1:{{port}}', uuid: {}, tls: {{sni: localhost, insecure: true, alpn: [h3]}}, transport: {{xhttp: {{path: /x}}}}}}",
                user.uuid
            )
        },
        udp: true,
    },
    Case {
        name: "trojan-yamux",
        inbound: "trojan: {listen: '127.0.0.1:{port}', users: {users}, {tls}, mux: {}}",
        user: password,
        outbound: |user| {
            format!(
                "trojan: {{server: '127.0.0.1:{{port}}', password: {}, {CLIENT_TLS}, mux: {{yamux: {{max_connections: 1}}}}}}",
                user.password
            )
        },
        udp: true,
    },
    Case {
        name: "anytls",
        inbound: "anytls: {listen: '127.0.0.1:{port}', users: {users}, {tls}}",
        user: password,
        outbound: |user| {
            format!(
                "anytls: {{server: '127.0.0.1:{{port}}', password: {}, {CLIENT_TLS}}}",
                user.password
            )
        },
        udp: true,
    },
    // The outbound does not open the replies to a multi-user flow, so UDP is left out.
    Case {
        name: "shadowsocks",
        inbound: "shadowsocks: {listen: '127.0.0.1:{port}', method: 2022-blake3-aes-128-gcm, password: 'dPbOJ32Gm1iOmcGttUzeBQ==', users: {users}}",
        user: |user| format!("{{name: {}, password: '{}'}}", user.name, user.key),
        outbound: |user| {
            format!(
                "shadowsocks: {{server: '127.0.0.1:{{port}}', method: 2022-blake3-aes-128-gcm, password: '{SERVER_KEY}:{}'}}",
                user.key
            )
        },
        udp: false,
    },
    Case {
        name: "shadowsocks-h2mux",
        inbound: "shadowsocks: {listen: '127.0.0.1:{port}', method: 2022-blake3-aes-128-gcm, password: 'dPbOJ32Gm1iOmcGttUzeBQ==', users: {users}, mux: {}}",
        user: |user| format!("{{name: {}, password: '{}'}}", user.name, user.key),
        outbound: |user| {
            format!(
                "shadowsocks: {{server: '127.0.0.1:{{port}}', method: 2022-blake3-aes-128-gcm, password: '{SERVER_KEY}:{}', mux: {{h2mux: {{max_connections: 1}}}}}}",
                user.key
            )
        },
        udp: true,
    },
    // The user is the ShadowTLS inbound's, and the connections are those of its `detour`.
    Case {
        name: "shadowtls",
        inbound: "shadowtls: {listen: '127.0.0.1:{port}', version: 3, users: {users}, handshake: {server: '127.0.0.1:{site}'}, detour: inner}",
        user: password,
        outbound: |user| {
            format!(
                "shadowtls: {{server: '127.0.0.1:{{port}}', version: 3, password: {}, {CLIENT_TLS}}}",
                user.password
            )
        },
        udp: false,
    },
    Case {
        name: "socks",
        inbound: "socks: {listen: '127.0.0.1:{port}', users: {users}}",
        user: account,
        outbound: |user| {
            format!(
                "socks: {{server: '127.0.0.1:{{port}}', username: {}, password: {}}}",
                user.name, user.password
            )
        },
        udp: true,
    },
    Case {
        name: "http",
        inbound: "http: {listen: '127.0.0.1:{port}', users: {users}}",
        user: account,
        outbound: |user| {
            format!(
                "http: {{server: '127.0.0.1:{{port}}', username: {}, password: {}}}",
                user.name, user.password
            )
        },
        udp: false,
    },
    Case {
        name: "mixed",
        inbound: "mixed: {listen: '127.0.0.1:{port}', users: {users}}",
        user: account,
        outbound: |user| {
            format!(
                "socks: {{server: '127.0.0.1:{{port}}', username: {}, password: {}}}",
                user.name, user.password
            )
        },
        udp: true,
    },
];

fn server_config(ports: &[u16], users: &[&User]) -> String {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/system/tls/tests/data");
    let tls = format!(
        "tls: {{certificate_path: '{}', key_path: '{}'}}",
        data.join("server.pem").display(),
        data.join("server.key").display()
    );
    let h3 = tls.replace("}", ", alpn: [h3]}");
    // Any TLS 1.3 server does for the handshake ShadowTLS relays.
    let site = CASES.iter().position(|case| case.name == "anytls").unwrap();
    let mut config = String::from(
        "inbounds:\n  inner: {shadowsocks: {listen: '127.0.0.1:0', network: tcp, method: aes-128-gcm, password: inner}}\n",
    );
    for (case, port) in CASES.iter().zip(ports) {
        let users: Vec<String> = users.iter().map(|user| (case.user)(user)).collect();
        let inbound = case
            .inbound
            .replace("{port}", &port.to_string())
            .replace("{site}", &ports[site].to_string())
            .replace("{users}", &format!("[{}]", users.join(", ")))
            .replace("{tls}", &tls)
            .replace("{h3}", &h3);
        config += &format!("  {}: {{{inbound}}}\n", case.name);
    }
    config + "outbounds:\n  direct: {direct: }\nroute: {final: {outbound: direct}}\n"
}

/// A SOCKS inbound for each user of each case, routed through the outbound of the same name.
/// One shard, as AnyTLS takes an idle session only for a connection on the session's own.
fn client_config(servers: &[u16], entrances: &[[u16; 2]]) -> String {
    let (mut inbounds, mut outbounds, mut rules) = (String::new(), String::new(), String::new());
    for ((case, server), entrances) in CASES.iter().zip(servers).zip(entrances) {
        for (user, entrance) in [&ALICE, &BOB].into_iter().zip(entrances) {
            let name = format!("{}-{}", case.name, user.name);
            let outbound = (case.outbound)(user).replace("{port}", &server.to_string());
            inbounds += &format!("  {name}: {{socks: {{listen: '127.0.0.1:{entrance}'}}}}\n");
            let out = match case.name {
                "shadowtls" => {
                    outbounds += &format!("  {name}-tls: {{{outbound}}}\n");
                    format!(
                        "shadowsocks: {{method: aes-128-gcm, password: inner}}, dial: {{detour: {name}-tls}}"
                    )
                }
                _ => outbound,
            };
            outbounds += &format!("  {name}: {{{out}}}\n");
            rules += &format!("    - {{match: {{inbound: {name}}}, to: {{outbound: {name}}}}}\n");
        }
    }
    format!(
        "runtime: {{shards: 1}}\ninbounds:\n{inbounds}outbounds:\n  direct: {{direct: }}\n{outbounds}route:\n  final: {{outbound: direct}}\n  rules:\n{rules}"
    )
}

struct Running {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
}

impl Running {
    fn start(path: &Path) -> Running {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["run", "-c"])
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = BufReader::new(child.stderr.take().unwrap());
        let kept = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in lines.lines().map_while(Result::ok) {
                kept.lock().unwrap().push(line);
            }
        });
        Running { child, log }
    }

    fn text(&self) -> String {
        self.log.lock().unwrap().join("\n")
    }

    /// Waits for a line with `what` and returns it.
    fn wait(&self, what: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let found = self.text();
            if let Some(line) = found.lines().find(|line| line.contains(what)) {
                return line.to_string();
            }
            assert!(Instant::now() < deadline, "no `{what}`:\n{found}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn echo() -> SocketAddr {
    let tcp = TcpListener::bind(("127.0.0.1", ours_testkit::free_port())).unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(address).unwrap();
    std::thread::spawn(move || {
        for stream in tcp.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut from = stream.try_clone().unwrap();
                let mut to = stream;
                let _ = std::io::copy(&mut from, &mut to);
            });
        }
    });
    std::thread::spawn(move || {
        let mut packet = [0; 2048];
        while let Ok((size, from)) = udp.recv_from(&mut packet) {
            let _ = udp.send_to(&packet[..size], from);
        }
    });
    address
}

fn request(command: u8, to: SocketAddr) -> Vec<u8> {
    let mut request = vec![5, command, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&to.port().to_be_bytes());
    request
}

/// A connection to `to` through the SOCKS inbound at `entrance`.
fn connect(entrance: u16, to: SocketAddr) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", entrance))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.write_all(&[5, 1, 0])?;
    stream.read_exact(&mut [0; 2])?;
    stream.write_all(&request(1, to))?;
    Ok(stream)
}

/// Whether `payload` comes back over a connection within `timeout`; `first` when it is the first
/// on it, which the reply to the request comes before.
fn echoes(stream: &mut TcpStream, first: bool, timeout: Duration) -> bool {
    let payload = b"over tcp";
    let mut got = vec![0; payload.len() + if first { 10 } else { 0 }];
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.write_all(payload).is_ok()
        && stream.read_exact(&mut got).is_ok()
        && got.ends_with(payload)
}

struct Associate {
    socket: UdpSocket,
    to: SocketAddr,
    control: TcpStream,
}

impl Associate {
    fn open(entrance: u16, to: SocketAddr) -> Associate {
        let mut control = connect_control(entrance);
        let mut reply = [0; 10];
        control.read_exact(&mut reply).unwrap();
        let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(relay).unwrap();
        control.set_nonblocking(true).unwrap();
        Associate {
            socket,
            to,
            control,
        }
    }

    /// Whether a packet comes back within `timeout`; sent again meanwhile, as UDP may lose it.
    /// The relay ends with the control connection, and no packet goes there from then on: the port
    /// may already be the relay of another test, which would take this for its client and answer.
    fn echoes(&self, timeout: Duration) -> bool {
        let mut packet = request(0, self.to);
        packet[0] = 0;
        packet.extend_from_slice(b"over udp");
        self.socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let deadline = Instant::now() + timeout;
        let open = || {
            let read = self.control.peek(&mut [0]);
            matches!(read, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        };
        while Instant::now() < deadline && open() {
            let _ = self.socket.send(&packet);
            let mut got = [0; 2048];
            if let Ok(size) = self.socket.recv(&mut got)
                && got[..size].ends_with(b"over udp")
            {
                return true;
            }
        }
        false
    }
}

fn connect_control(entrance: u16) -> TcpStream {
    let mut control = TcpStream::connect(("127.0.0.1", entrance)).unwrap();
    control.set_read_timeout(Some(TIMEOUT)).unwrap();
    control.write_all(&[5, 1, 0]).unwrap();
    control.read_exact(&mut [0; 2]).unwrap();
    control
        .write_all(&request(3, SocketAddr::from(([0, 0, 0, 0], 0))))
        .unwrap();
    control
}

/// What one user has open through one protocol.
struct Open {
    case: &'static Case,
    entrance: u16,
    tcp: TcpStream,
    udp: Option<Associate>,
}

/// The server and a client with a SOCKS inbound for each user of each case.
struct Bench {
    to: SocketAddr,
    servers: Vec<u16>,
    entrances: Vec<[u16; 2]>,
    server_path: PathBuf,
    server: Running,
    client: Running,
}

impl Bench {
    fn start(name: &str) -> Bench {
        let servers: Vec<u16> = CASES.iter().map(|_| ours_testkit::free_port()).collect();
        let entrances: Vec<[u16; 2]> = CASES
            .iter()
            .map(|_| [(); 2].map(|()| ours_testkit::free_port()))
            .collect();
        let dir = tempdir(name);
        let (server_path, client_path) = (dir.join("server.yaml"), dir.join("client.yaml"));
        std::fs::write(&server_path, server_config(&servers, &[&ALICE, &BOB])).unwrap();
        std::fs::write(&client_path, client_config(&servers, &entrances)).unwrap();
        let server = Running::start(&server_path);
        server.wait("ours started");
        let client = Running::start(&client_path);
        client.wait("ours started");
        Bench {
            to: echo(),
            servers,
            entrances,
            server_path,
            server,
            client,
        }
    }

    fn logs(&self) -> String {
        format!(
            "server:\n{}\nclient:\n{}",
            self.server.text(),
            self.client.text()
        )
    }

    /// Opens a connection and a UDP flow through every case, for the user of this index.
    fn open(&self, user: usize) -> Vec<Open> {
        let connect = |name: &str, entrance: u16| {
            let mut tcp = connect(entrance, self.to).unwrap();
            assert!(
                echoes(&mut tcp, true, TIMEOUT),
                "{name}: no TCP\n{}",
                self.logs()
            );
            tcp
        };
        CASES
            .iter()
            .zip(&self.entrances)
            .map(|(case, entrances)| {
                let (name, entrance) = (case.name, entrances[user]);
                // Leaves a session behind for the next connection, where a client keeps idle ones.
                // XHTTP does not tell the server at once that a connection is over: it would count.
                if name != "vless-h3" {
                    drop(connect(name, entrance));
                }
                let tcp = connect(name, entrance);
                let udp = case.udp.then(|| Associate::open(entrance, self.to));
                if let Some(udp) = &udp {
                    assert!(udp.echoes(TIMEOUT), "{name}: no UDP\n{}", self.logs());
                }
                Open {
                    case,
                    entrance,
                    tcp,
                    udp,
                }
            })
            .collect()
    }

    /// Reloads the server with `config`, which is to close `closed` connections.
    fn reload(&self, config: &str, closed: usize) {
        std::fs::write(&self.server_path, config).unwrap();
        let status = Command::new("kill")
            .args(["-HUP", &self.server.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let reloaded = self.server.wait("reloaded (");
        assert!(
            reloaded.contains(&format!(" {closed} connections closed")),
            "expected {closed} closed: {reloaded}\n{}",
            self.logs()
        );
    }

    /// Nothing the user opened works, nor does what the user's client opens now.
    fn refused(&self, mut open: Open) {
        let name = open.case.name;
        assert!(
            !echoes(&mut open.tcp, false, REFUSED),
            "{name}: the connection is still open\n{}",
            self.logs()
        );
        let mut fresh = connect(open.entrance, self.to).unwrap();
        assert!(
            !echoes(&mut fresh, true, REFUSED),
            "{name}: a new connection opened\n{}",
            self.logs()
        );
        if let Some(udp) = open.udp {
            assert!(
                !udp.echoes(REFUSED),
                "{name}: UDP still flows\n{}",
                self.logs()
            );
            assert!(
                !Associate::open(open.entrance, self.to).echoes(REFUSED),
                "{name}: a new UDP flow opened\n{}",
                self.logs()
            );
        }
    }

    fn undisturbed(&self, mut open: Open) {
        let name = open.case.name;
        assert!(
            echoes(&mut open.tcp, false, TIMEOUT),
            "{name}: the connection was closed\n{}",
            self.logs()
        );
        if let Some(udp) = open.udp {
            assert!(udp.echoes(TIMEOUT), "{name}: UDP stopped\n{}", self.logs());
        }
    }
}

/// How many connections a user has open through the cases `which` picks.
fn count(which: impl Fn(&Case) -> bool) -> usize {
    CASES
        .iter()
        .filter(|case| which(case))
        .map(|case| 1 + usize::from(case.udp))
        .sum()
}

fn revoked(name: &str, users: &[&User]) {
    let bench = Bench::start(name);
    let (alice, bob) = (bench.open(0), bench.open(1));
    // The connections through ShadowTLS are the inner inbound's, which has no users: they end
    // with the stream under them and are not counted.
    bench.reload(
        &server_config(&bench.servers, users),
        count(|case| case.name != "shadowtls"),
    );
    std::thread::scope(|scope| {
        for open in alice {
            scope.spawn(|| bench.refused(open));
        }
    });
    for open in bob {
        bench.undisturbed(open);
    }
}

#[test]
fn a_removed_user_loses_every_connection_and_session() {
    revoked("removed", &[&BOB]);
}

#[test]
fn a_changed_key_ends_what_the_old_one_opened() {
    revoked("rekeyed", &[&ALICE_REKEYED, &BOB]);
}

/// A rebuilt QUIC inbound takes its connections with it, and the reload says so.
#[test]
fn the_connections_of_a_rebuilt_quic_inbound_count_as_closed() {
    let bench = Bench::start("rebuilt");
    let (alice, bob) = (bench.open(0), bench.open(1));
    let quic = |case: &Case| matches!(case.name, "hysteria" | "hysteria2" | "tuic" | "vless-h3");
    let config = server_config(&bench.servers, &[&ALICE, &BOB])
        .replace(
            "hysteria: {listen",
            "hysteria: {disable_mtu_discovery: true, listen",
        )
        .replace("hysteria2: {listen", "hysteria2: {up_mbps: 200, listen")
        .replace("tuic: {listen", "tuic: {auth_timeout: 5s, listen")
        .replace("path: /x", "path: /y");
    bench.reload(&config, 2 * count(quic));
    for mut open in alice.into_iter().chain(bob) {
        if quic(open.case) {
            assert!(
                !echoes(&mut open.tcp, false, REFUSED),
                "{}: the connection outlived its inbound\n{}",
                open.case.name,
                bench.logs()
            );
        } else {
            bench.undisturbed(open);
        }
    }
}

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ours-revoke-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
