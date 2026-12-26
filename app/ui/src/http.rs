//! Loopback-only HTTP transport with a bounded queue, authenticated by the token of the run, or by
//! the Basic credentials of `admin.users` and the sessions opened with them.
use crate::api::{PREFIX, Reply, Request};
use crate::auth::{Auth, CHALLENGE, Denied, random, random_token};
use crate::options::{AdminRole, AdminUser};
#[cfg(feature = "dashboard")]
use std::io::Read;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot},
};
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;
/// How long a client has to send its request; short, since a connection holds one of few places.
/// The check of its credentials is not counted: hashes are checked one at a time.
const READING: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 5000 });
const WRITING: Duration = Duration::from_secs(15);

/// An answer of the API longer than this is compressed for a client that asks for it.
const GZIP_FROM: usize = 1024;
/// And from here on outside the main thread, which everything else of the API waits for.
const GZIP_APART: usize = 32 * 1024;
const LABEL: &str = if cfg!(feature = "dashboard") {
    "Dashboard"
} else {
    "Admin API (no dashboard in this build)"
};

/// Requests that passed authentication, waiting for the signal loop. Dropped, it stops listening.
pub struct Requests {
    received: mpsc::Receiver<Request>,
    auth: Arc<Auth>,
    authority: Arc<str>,
    accepting: tokio::task::AbortHandle,
}
impl Drop for Requests {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}
impl Requests {
    pub async fn next(&mut self) -> Option<Request> {
        self.received.recv().await
    }
    /// Takes the users of the configuration that now runs, forgetting the credentials checked
    /// against the previous ones.
    pub fn configure(&self, users: &[AdminUser]) {
        if self.auth.configure(users) {
            self.auth.print_url(LABEL, &self.authority);
        }
    }
    /// Listens on `addr` with the same token and sessions, for `users`: who is let in here is let
    /// in there, and back again.
    pub async fn moved(&self, addr: &str, users: &[AdminUser]) -> Result<Requests, String> {
        let listener = bind(addr).await?;
        self.auth.configure(users);
        serve(listener, Arc::clone(&self.auth))
    }
}

/// Listens on `addr`, accepting Basic authentication with configured users or a random token.
pub async fn listen(addr: &str, users: &[AdminUser]) -> Result<Requests, String> {
    let listener = bind(addr).await?;
    let token = random_token().map_err(|e| e.to_string())?;
    let key = random().map_err(|e| e.to_string())?;
    serve(listener, Arc::new(Auth::new(token, key, users)))
}

async fn bind(addr: &str) -> Result<TcpListener, String> {
    let addr: SocketAddr = addr
        .parse()
        .map_err(|_| "--dashboard requires a loopback IP:port")?;
    if !addr.ip().is_loopback() {
        return Err(
            "dashboard must bind to a loopback address (use an SSH tunnel for remote access)"
                .into(),
        );
    }
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("dashboard: {e}"))
}

fn serve(listener: TcpListener, auth: Arc<Auth>) -> Result<Requests, String> {
    let authority: Arc<str> = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string()
        .into();
    auth.print_url(LABEL, &authority);
    let (sender, receiver) = mpsc::channel(16);
    let served = (Arc::clone(&auth), Arc::clone(&authority));
    let accepting = ours_api::task::spawn(async move {
        let permits = Arc::new(Semaphore::new(32));
        let mut accepting = ours_runtime::listen::Accepting::default();
        loop {
            let (mut socket, peer) = accepting.next(&listener, "admin").await;
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                // Answered at once, briefly, rather than closed without a word.
                ours_api::task::spawn(async move {
                    let reply = Reply::error(503, "too many admin connections; retry");
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        write(
                            &mut socket,
                            reply.status,
                            reply.kind,
                            reply.body.as_bytes(),
                            "",
                            false,
                        ),
                    )
                    .await;
                });
                continue;
            };
            let (sender, auth, authority) =
                (sender.clone(), Arc::clone(&auth), Arc::clone(&authority));
            ours_api::task::spawn(async move {
                let _permit = permit;
                let mut client = Client::default();
                let mut unread = false;
                // Only reading and writing are timed: a request the signal loop has taken runs
                // to its end, and its answer is not dropped for having waited.
                let reply = match read(&mut socket, &auth, peer, &authority, &mut client).await {
                    Ok(Incoming::Static(reply)) => reply,
                    #[cfg(feature = "dashboard")]
                    Ok(Incoming::Asset(asset)) => {
                        let _ = tokio::time::timeout(
                            WRITING,
                            write_asset(&mut socket, asset, client.head),
                        )
                        .await;
                        return;
                    }
                    Ok(Incoming::Api(method, path, body)) => {
                        let (respond, receive) = oneshot::channel();
                        if sender
                            .try_send(Request {
                                method,
                                path,
                                body,
                                respond,
                            })
                            .is_err()
                        {
                            Reply::error(503, "admin queue busy; retry")
                        } else {
                            tokio::select! {
                                reply = receive => reply.unwrap_or_else(|_| Reply::error(503, "admin stopped")),
                                // Dropping the receiver tells the loop nobody waits any more.
                                () = hung_up(&mut socket) => return,
                            }
                        }
                    }
                    Err((status, reason)) => {
                        // One that sends too slowly has had its time.
                        unread = status != 408;
                        match status {
                            401 => Reply::sign_in(&reason, auth.basic()),
                            _ => Reply::error(status, &reason),
                        }
                    }
                };
                let mut extra = match reply.status == 401 && auth.basic() {
                    // A challenge a browser knows opens its own window over the page's form.
                    true if client.page => "WWW-Authenticate: Bearer realm=\"ours\"\r\n",
                    true => CHALLENGE,
                    false => "",
                }
                .to_string();
                let long = reply.body.len() > GZIP_FROM;
                if long {
                    extra.push_str("Vary: Accept-Encoding\r\n");
                }
                let body = reply.body.into_bytes();
                let body = match long && client.gzip {
                    true => {
                        extra.push_str("Content-Encoding: gzip\r\n");
                        gzipped(body).await
                    }
                    false => body,
                };
                let written = write(
                    &mut socket,
                    reply.status,
                    reply.kind,
                    &body,
                    &extra,
                    client.head,
                );
                let _ = tokio::time::timeout(WRITING, written).await;
                // Closed with a part of the request unread, the connection is reset, and the
                // client may lose the answer.
                if unread {
                    let _ = socket.shutdown().await;
                    let _ = tokio::time::timeout(READING, hung_up(&mut socket)).await;
                }
            });
        }
    });
    Ok(Requests {
        received: receiver,
        auth: served.0,
        authority: served.1,
        accepting: accepting.abort_handle(),
    })
}
async fn gzipped(body: Vec<u8>) -> Vec<u8> {
    use std::io::Write;
    let apart = body.len() >= GZIP_APART;
    let pack = move || {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(&body)
            .and_then(|()| encoder.finish())
            .expect("writing to a vector does not fail")
    };
    if !apart {
        return pack();
    }
    tokio::task::spawn_blocking(pack)
        .await
        .expect("compressing does not panic")
}
/// Returns once the client closed its side: it no longer waits for an answer.
async fn hung_up(socket: &mut TcpStream) {
    let mut buffer = [0u8; 512];
    while let Ok(1..) = socket.read(&mut buffer).await {}
}
/// What a request says of how its answer is to be written.
#[derive(Default)]
struct Client {
    /// `HEAD`: without the body.
    head: bool,
    gzip: bool,
    /// The dashboard's own request, which shows a form of its own when it is refused.
    page: bool,
}
enum Incoming {
    Static(Reply),
    #[cfg(feature = "dashboard")]
    Asset(Asset),
    Api(String, String, Vec<u8>),
}
async fn read<S: AsyncReadExt + Unpin>(
    socket: &mut S,
    auth: &Auth,
    peer: SocketAddr,
    authority: &str,
    client: &mut Client,
) -> Result<Incoming, (u16, String)> {
    let mut deadline = tokio::time::Instant::now() + READING;
    let mut data = Vec::new();
    let end = loop {
        if let Some(pos) = data.windows(4).position(|s| s == b"\r\n\r\n") {
            break pos + 4;
        }
        if data.len() >= MAX_HEAD {
            return Err((431, "headers too large".into()));
        }
        let mut buffer = [0u8; 2048];
        let count = timed(deadline, socket.read(&mut buffer)).await?;
        if count == 0 {
            return Err((400, "incomplete headers".into()));
        }
        data.extend_from_slice(&buffer[..count]);
    };
    if end > MAX_HEAD {
        return Err((431, "headers too large".into()));
    }
    let head = std::str::from_utf8(&data[..end]).map_err(|_| (400, "invalid headers".into()))?;
    let mut lines = head.split("\r\n");
    let request: Vec<_> = lines.next().unwrap_or("").split_whitespace().collect();
    if request.len() != 3 || request[2] != "HTTP/1.1" {
        return Err((400, "HTTP/1.1 required".into()));
    }
    // HEAD is answered as GET is, without the body.
    client.head = request[0] == "HEAD";
    let method = if client.head { "GET" } else { request[0] }.to_string();
    let path = request[1].to_string();
    let mut headers = std::collections::HashMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (key, value) = line.split_once(':').ok_or((400, "invalid header".into()))?;
        if headers
            .insert(key.to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return Err((400, "duplicate header".into()));
        }
    }
    let authorization = headers.get("authorization").map(|value| value.to_string());
    let authorization = authorization.as_deref();
    client.page = headers.contains_key("x-ours-page")
        || authorization
            .and_then(|value| value.get(..7))
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer "));
    let encoding = headers.get("accept-encoding").copied();
    client.gzip = encoding.is_some() && accepts_gzip(encoding);
    let host = headers.get("host").copied().unwrap_or("");
    if !local(host, authority) {
        if method == "GET" && path == "/" {
            return Ok(Incoming::Static(Reply {
                status: 403,
                body: elsewhere(host, authority),
                kind: "text/html; charset=utf-8",
            }));
        }
        return Err((403, "invalid Host".into()));
    }
    if headers
        .get("origin")
        .is_some_and(|origin| *origin != format!("http://{host}"))
    {
        return Err((403, "cross-origin request denied".into()));
    }
    if headers.contains_key("transfer-encoding") {
        return Err((400, "transfer encoding is unsupported".into()));
    }
    let length: usize = headers
        .get("content-length")
        .map_or(Ok(0), |n| n.parse())
        .map_err(|_| (400, "invalid length".into()))?;
    if length > MAX_BODY {
        return Err((413, "configuration exceeds 2 MiB".into()));
    }
    // The dashboard's files hold nothing of the configuration: the page signs in by itself.
    #[cfg(feature = "dashboard")]
    if method == "GET"
        && let Some(asset) = Asset::find(&path, encoding)
    {
        return Ok(Incoming::Asset(asset));
    }
    if !path.starts_with("/api/") {
        return Err((404, "not found".into()));
    }
    let bare = path.split('?').next().unwrap_or_default();
    let session = match bare.strip_prefix(PREFIX) {
        Some(session @ ("session" | "session/close")) if method == "POST" => Some(session),
        _ => None,
    };
    if session == Some("session") && !auth.basic() {
        return Err((400, "sign in with the token of this run".into()));
    }
    let checking = tokio::time::Instant::now();
    let user = authorize(auth, authorization, peer, session == Some("session")).await?;
    if user
        .as_ref()
        .is_some_and(|user| user.role == AdminRole::Metrics)
        && (method != "GET" || bare != "/api/v1/metrics")
    {
        return Err((
            403,
            "the metrics role reads GET /api/v1/metrics only".into(),
        ));
    }
    deadline += checking.elapsed();
    if method != "GET" && method != "POST" {
        return Err((405, "method not allowed".into()));
    }
    while data.len() < end + length {
        let mut buffer = [0u8; 8192];
        let remaining = (end + length - data.len()).min(buffer.len());
        let count = timed(deadline, socket.read(&mut buffer[..remaining])).await?;
        if count == 0 {
            return Err((400, "incomplete body".into()));
        }
        data.extend_from_slice(&buffer[..count]);
    }
    match (session, user) {
        (Some("session"), Some(user)) => {
            let (name, role) = (user.username.clone(), user.role);
            let token = auth
                .open_session(user)
                .map_err(|e| (503, format!("open a session: {e}")))?;
            Ok(Incoming::Static(Reply::session(&token, &name, role)))
        }
        (Some(_), _) => Ok(Incoming::Static(Reply::closed(
            auth.close_session(authorization),
        ))),
        (None, _) => Ok(Incoming::Api(
            method,
            path,
            data[end..end + length].to_vec(),
        )),
    }
}
/// A read of the request that ends by `deadline`.
async fn timed(
    deadline: tokio::time::Instant,
    reading: impl Future<Output = io::Result<usize>>,
) -> Result<usize, (u16, String)> {
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(read) => read.map_err(|e| (400, e.to_string())),
        Err(_) => Err((408, "request not received in time".into())),
    }
}
/// Whether `host` names the listener on `authority` from this machine: by its address, as
/// `localhost`, or by a loopback address and another port, as an SSH tunnel forwards it. A name
/// that only resolves to loopback is refused, so a page of another site cannot reach the API by
/// rebinding its name.
fn local(host: &str, authority: &str) -> bool {
    if host == authority {
        return true;
    }
    let name = match host.rsplit_once(':') {
        Some((name, port))
            if !name.is_empty()
                && port.parse::<u16>().is_ok()
                && (!name.contains(':') || name.ends_with(']')) =>
        {
            name
        }
        _ => host,
    };
    let ip = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(name);
    name.eq_ignore_ascii_case("localhost")
        || ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn escaped(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            c => c.to_string(),
        })
        .collect()
}
/// The page `/` answers with when opened by a name it does not take.
fn elsewhere(host: &str, authority: &str) -> String {
    let host = escaped(host);
    let port = authority.rsplit(':').next().unwrap_or_default();
    format!(
        "<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><title>ours</title>\
         <p>Имя «{host}» не принимается: панель открывается только по локальному адресу сервера. \
         Выполните на своём компьютере, заменив router адресом сервера:</p>\
         <pre>ssh -L {port}:{authority} router</pre>\
         <p>Пока команда работает, панель открыта на этом компьютере: адрес 127.0.0.1, порт {port}. \
         Так страница защищена от сайтов, которые выдают себя за локальный адрес.</p>\
         <div lang=\"en\"><p>The name “{host}” is not taken: the dashboard opens at a local address \
         of the server only. Run this on your computer, with the address of the server for router:</p>\
         <pre>ssh -L {port}:{authority} router</pre>\
         <p>While it runs, the dashboard is open on that computer: address 127.0.0.1, port {port}. \
         This keeps out the sites that pass for a local address.</p></div></html>\n"
    )
}

/// The user of a request, `None` for the token of the run. A session opens with a name and
/// password only, or it would outlast its own limit.
async fn authorize(
    auth: &Auth,
    authorization: Option<&str>,
    peer: SocketAddr,
    opening: bool,
) -> Result<Option<AdminUser>, (u16, String)> {
    let given = authorization.filter(|value| {
        !opening
            || value
                .get(..6)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "))
    });
    auth.user(given, peer).await.map_err(|denied| match denied {
        Denied::Unauthorized { basic: true } if opening && given.is_some() => {
            (401, "wrong name or password".into())
        }
        Denied::Unauthorized { basic: true } => {
            (401, "sign in as one of the users of `admin.users`".into())
        }
        Denied::Unauthorized { basic: false } => (
            401,
            "open the dashboard URL printed by the running process, or enter its token".into(),
        ),
    })
}
/// Writes an answer with the headers each has and `extra`, whole header lines.
async fn write(
    socket: &mut TcpStream,
    status: u16,
    kind: &str,
    body: &[u8],
    extra: &str,
    head: bool,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "",
    };
    let header = format!(
        "HTTP/1.1 {} {reason}\r\n{extra}Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",
        status,
        kind,
        body.len()
    );
    socket.write_all(header.as_bytes()).await?;
    if head {
        return Ok(());
    }
    socket.write_all(body).await
}

/// A file of the dashboard, kept compressed with gzip by `build.rs`.
#[cfg(feature = "dashboard")]
struct Asset {
    body: std::borrow::Cow<'static, [u8]>,
    kind: &'static str,
    gzip: bool,
}

#[cfg(feature = "dashboard")]
impl Asset {
    /// The file at `path`, inflated for a client whose `Accept-Encoding` leaves gzip out.
    fn find(path: &str, accept: Option<&str>) -> Option<Asset> {
        macro_rules! gz {
            ($name:literal) => {
                include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".gz"))
            };
        }
        let (body, kind): (&'static [u8], _) = match path {
            "/" => (gz!("index.html"), "text/html; charset=utf-8"),
            "/app.js" => (gz!("app.js"), "text/javascript; charset=utf-8"),
            "/style.css" => (gz!("style.css"), "text/css; charset=utf-8"),
            "/favicon.svg" => (gz!("favicon.svg"), "image/svg+xml"),
            _ => return None,
        };
        if accepts_gzip(accept) {
            return Some(Asset {
                body: body.into(),
                kind,
                gzip: true,
            });
        }
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(body)
            .read_to_end(&mut plain)
            .expect("build.rs wrote valid gzip");
        Some(Asset {
            body: plain.into(),
            kind,
            gzip: false,
        })
    }
}

/// RFC 9110 12.5.3: no `Accept-Encoding` accepts any coding; otherwise gzip must be listed
/// without `q=0`.
fn accepts_gzip(accept: Option<&str>) -> bool {
    let Some(accept) = accept else {
        return true;
    };
    accept.split(',').any(|coding| {
        let mut parts = coding.split(';').map(str::trim);
        let name = parts.next().unwrap_or("");
        let refused = parts.any(|parameter| {
            parameter
                .strip_prefix("q=")
                .is_some_and(|q| q.parse::<f32>().is_ok_and(|q| q == 0.0))
        });
        (name.eq_ignore_ascii_case("gzip") || name == "*") && !refused
    })
}

#[cfg(feature = "dashboard")]
async fn write_asset(socket: &mut TcpStream, asset: Asset, head: bool) -> io::Result<()> {
    let extra = match asset.gzip {
        true => "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n",
        false => "Vary: Accept-Encoding\r\n",
    };
    write(socket, 200, asset.kind, &asset.body, extra, head).await
}

#[cfg(all(test, feature = "dashboard"))]
mod tests {
    use super::*;

    #[test]
    fn gzip_is_sent_only_where_the_client_takes_it() {
        for (accept, gzip) in [
            (None, true),
            (Some("gzip, deflate, br"), true),
            (Some("br;q=1.0, GZIP;q=0.5"), true),
            (Some("*"), true),
            (Some("identity"), false),
            (Some("gzip;q=0"), false),
            (Some("br, gzip;q=0.0"), false),
        ] {
            assert_eq!(accepts_gzip(accept), gzip, "{accept:?}");
        }
    }

    #[test]
    fn an_identity_client_gets_the_file_as_written() {
        let asset = Asset::find("/", Some("identity")).unwrap();
        assert!(!asset.gzip);
        assert_eq!(
            &*asset.body,
            include_bytes!(concat!(env!("OUT_DIR"), "/web/index.html"))
        );
        let packed = Asset::find("/", Some("gzip")).unwrap();
        assert!(packed.gzip && packed.body.len() < asset.body.len());
        assert!(Asset::find("/missing", None).is_none());
    }
}

#[cfg(test)]
mod reading {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
    use base64::Engine;

    const AUTHORITY: &str = "127.0.0.1:9090";

    fn auth() -> Auth {
        // The least cost there is: under emulation a hash of the default one takes seconds.
        let cost = Params::new(8, 1, 1, None).unwrap();
        let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
            .hash_password_with_salt(b"secret", b"0123456789abcdef")
            .unwrap()
            .to_string();
        let users = [AdminUser {
            username: "admin".into(),
            password_hash: hash,
            role: AdminRole::Admin,
        }];
        Auth::new("t0ken".into(), [7; 32], &users)
    }

    fn request(body: &str, sent: usize) -> Vec<u8> {
        let credentials = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let mut request = format!(
            "POST /api/v1/apply HTTP/1.1\r\nHost: {AUTHORITY}\r\nAuthorization: Basic {credentials}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body.as_bytes()[..sent]);
        request
    }

    #[tokio::test]
    async fn a_request_waiting_for_its_sign_in_is_not_late() {
        let auth = auth();
        let held = auth.hashing().acquire().await.unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(&request("{}", 2)).await.unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let mut answered = Client::default();
        let reading = read(&mut server, &auth, peer, AUTHORITY, &mut answered);
        let release = async {
            tokio::time::sleep(READING * 3).await;
            drop(held);
            std::future::pending::<()>().await
        };
        let read = tokio::select! {
            read = reading => read,
            () = release => unreachable!(),
        };
        assert!(
            matches!(&read, Ok(Incoming::Api(method, path, body)) if method == "POST" && path == "/api/v1/apply" && body == b"{}"),
            "after a sign-in that waited {:?}: {:?}",
            READING * 3,
            read.err()
        );
    }

    #[tokio::test]
    async fn a_body_not_sent_in_time_is_answered_408() {
        let auth = auth();
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(&request("{\"a\":1}", 2)).await.unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let read = tokio::time::timeout(
            READING * 10,
            read(&mut server, &auth, peer, AUTHORITY, &mut Client::default()),
        )
        .await
        .expect("no answer to a body that never ends");
        assert!(
            matches!(&read, Err((408, _))),
            "a body cut short: {:?}",
            read.err()
        );
    }
}

/// The request reader and the credential check, without a socket, for the fuzz targets.
#[cfg(feature = "fuzzing")]
pub mod fuzz {
    use super::*;

    pub const MAX_HEAD: usize = super::MAX_HEAD;
    pub const MAX_BODY: usize = super::MAX_BODY;

    /// What reading a request let through.
    #[derive(Debug)]
    pub enum Read {
        Static(u16),
        Asset,
        Api(String, String, Vec<u8>),
    }

    /// Who the reader and the checker answer to.
    pub struct Server(Auth);

    impl Server {
        pub fn new(token: &str, users: &[AdminUser]) -> Self {
            Server(Auth::new(token.into(), [7; 32], users))
        }

        pub async fn read(&self, bytes: &[u8], authority: &str) -> Result<Read, (u16, String)> {
            let peer = SocketAddr::from(([127, 0, 0, 1], 1));
            let mut bytes = bytes;
            Ok(
                match read(&mut bytes, &self.0, peer, authority, &mut Client::default()).await? {
                    Incoming::Static(reply) => Read::Static(reply.status),
                    Incoming::Asset(_) => Read::Asset,
                    Incoming::Api(method, path, body) => Read::Api(method, path, body),
                },
            )
        }

        pub async fn check(&self, authorization: Option<&str>) -> Option<AdminRole> {
            let peer = SocketAddr::from(([127, 0, 0, 1], 1));
            let user = self.0.user(authorization, peer).await.ok()?;
            Some(user.map_or(AdminRole::Admin, |user| user.role))
        }
    }

    pub fn accepts_gzip(accept: Option<&str>) -> bool {
        super::accepts_gzip(accept)
    }
}
