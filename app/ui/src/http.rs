//! Loopback-only HTTP transport with a bounded queue, authenticated by the token of the run or by
//! the Basic credentials of `admin.users`.
use crate::api::{Reply, Request};
use crate::auth::{Auth, CHALLENGE, Denied};
use crate::options::{AdminRole, AdminUser};
use std::{
    io::{self, Read},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot},
};
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;

/// Requests that passed authentication, waiting for the signal loop. Dropped, it stops listening.
pub struct Requests(mpsc::Receiver<Request>, Arc<Auth>, tokio::task::AbortHandle);
impl Drop for Requests {
    fn drop(&mut self) {
        self.2.abort();
    }
}
impl Requests {
    pub async fn next(&mut self) -> Option<Request> {
        self.0.recv().await
    }
    /// Takes the users of the configuration that now runs, forgetting the credentials checked
    /// against the previous ones.
    pub fn configure(&self, users: &[AdminUser]) {
        self.1.configure(users);
    }
}

/// Listens on `addr`, accepting Basic authentication with configured users or a random token.
pub async fn listen(addr: &str, users: &[AdminUser]) -> Result<Requests, String> {
    let addr: SocketAddr = addr
        .parse()
        .map_err(|_| "--dashboard requires a loopback IP:port")?;
    if !addr.ip().is_loopback() {
        return Err(
            "dashboard must bind to a loopback address (use an SSH tunnel for remote access)"
                .into(),
        );
    }
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("dashboard: {e}"))?;
    let mut random = [0u8; 64];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|e| e.to_string())?;
    let token: String = random[..32].iter().map(|b| format!("{b:02x}")).collect();
    let key: [u8; 32] = random[32..].try_into().expect("32 bytes");
    let authority: Arc<str> = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string()
        .into();
    let what = if cfg!(feature = "dashboard") {
        "Dashboard"
    } else {
        "Admin API (no dashboard in this build)"
    };
    let auth = Arc::new(Auth::new(token, key, authority.to_string(), users));
    auth.print_url(what);
    let (sender, receiver) = mpsc::channel(16);
    let served = auth.clone();
    let accepting = ours_api::task::spawn(async move {
        let permits = Arc::new(Semaphore::new(32));
        let mut accepting = ours_runtime::listen::Accepting::default();
        loop {
            let (mut socket, peer) = accepting.next(&listener, "admin").await;
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                // Answered at once, briefly, rather than closed without a word.
                ours_api::task::spawn(async move {
                    let reply = Reply::error(503, "too many admin connections; retry");
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), write(&mut socket, reply, ""))
                            .await;
                });
                continue;
            };
            let (sender, auth, authority) = (sender.clone(), auth.clone(), authority.clone());
            ours_api::task::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(Duration::from_secs(15), async {
                    let mut challenge = "";
                    let reply = match read(&mut socket, &auth, peer, &authority).await {
                        Ok(Incoming::Static(reply)) => reply,
                        #[cfg(feature = "dashboard")]
                        Ok(Incoming::Asset(asset)) => return write_asset(&mut socket, asset).await,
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
                                receive
                                    .await
                                    .unwrap_or_else(|_| Reply::error(503, "admin stopped"))
                            }
                        }
                        Err((status, reason)) => {
                            if status == 401 && auth.basic() {
                                challenge = CHALLENGE;
                            }
                            Reply::error(status, &reason)
                        }
                    };
                    write(&mut socket, reply, challenge).await
                })
                .await;
            });
        }
    });
    Ok(Requests(receiver, served, accepting.abort_handle()))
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
) -> Result<Incoming, (u16, String)> {
    let mut data = Vec::new();
    let end = loop {
        if let Some(pos) = data.windows(4).position(|s| s == b"\r\n\r\n") {
            break pos + 4;
        }
        if data.len() >= MAX_HEAD {
            return Err((431, "headers too large".into()));
        }
        let mut buffer = [0u8; 2048];
        let count = socket
            .read(&mut buffer)
            .await
            .map_err(|e| (400, e.to_string()))?;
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
    let (method, path) = (request[0].to_string(), request[1].to_string());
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
    // With users even the dashboard's files are behind the sign-in: the browser asks for the
    // credentials once, on the page, and sends them with each request after it.
    let role = match auth.basic() {
        true => Some(authorize(auth, &headers, peer).await?),
        false => None,
    };
    if role == Some(AdminRole::Metrics)
        && (method != "GET" || path.split('?').next() != Some("/api/v1/metrics"))
    {
        return Err((
            403,
            "the metrics role reads GET /api/v1/metrics only".into(),
        ));
    }
    if method == "GET" {
        #[cfg(feature = "dashboard")]
        if let Some(asset) = Asset::find(&path, headers.get("accept-encoding").copied()) {
            return Ok(Incoming::Asset(asset));
        }
    }
    if !path.starts_with("/api/") {
        return Err((404, "not found".into()));
    }
    if role.is_none() {
        authorize(auth, &headers, peer).await?;
    }
    if method != "GET" && method != "POST" {
        return Err((405, "method not allowed".into()));
    }
    while data.len() < end + length {
        let mut buffer = [0u8; 8192];
        let remaining = (end + length - data.len()).min(buffer.len());
        let count = socket
            .read(&mut buffer[..remaining])
            .await
            .map_err(|e| (400, e.to_string()))?;
        if count == 0 {
            return Err((400, "incomplete body".into()));
        }
        data.extend_from_slice(&buffer[..count]);
    }
    Ok(Incoming::Api(
        method,
        path,
        data[end..end + length].to_vec(),
    ))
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

/// The page `/` answers with when opened by a name it does not take.
fn elsewhere(host: &str, authority: &str) -> String {
    let host: String = host
        .chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            c => c.to_string(),
        })
        .collect();
    format!(
        "<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><title>ours</title>\
         <p>Дашборд открывается по адресу <a href=\"http://{authority}/\">http://{authority}/</a> \
         (или <code>localhost</code> и другой порт через SSH-туннель). Имя «{host}» не принимается: \
         так страница защищена от сайтов, которые выдают себя за локальный адрес.</p></html>\n"
    )
}

async fn authorize(
    auth: &Auth,
    headers: &std::collections::HashMap<String, &str>,
    peer: SocketAddr,
) -> Result<AdminRole, (u16, String)> {
    auth.check(headers.get("authorization").copied(), peer)
        .await
        .map_err(|denied| match denied {
            Denied::Unauthorized { basic: true } => {
                (401, "sign in as one of the users of `admin.users`".into())
            }
            Denied::Unauthorized { basic: false } => (
                401,
                "open the dashboard URL printed by the running process, or enter its token".into(),
            ),
        })
}
/// Writes `reply` with the headers every answer has and `extra`, whole header lines.
async fn write(socket: &mut TcpStream, reply: Reply, extra: &str) -> io::Result<()> {
    let body = reply.body.as_bytes();
    write_parts(socket, reply.status, reply.kind, body, extra).await
}
async fn write_parts(
    socket: &mut TcpStream,
    status: u16,
    kind: &str,
    body: &[u8],
    extra: &str,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\n{extra}Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",
        status,
        kind,
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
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
            "/i18n.js" => (gz!("i18n.js"), "text/javascript; charset=utf-8"),
            "/app.js" => (gz!("app.js"), "text/javascript; charset=utf-8"),
            "/adblock.js" => (gz!("adblock.js"), "text/javascript; charset=utf-8"),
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
#[cfg(feature = "dashboard")]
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
async fn write_asset(socket: &mut TcpStream, asset: Asset) -> io::Result<()> {
    let extra = match asset.gzip {
        true => "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n",
        false => "Vary: Accept-Encoding\r\n",
    };
    write_parts(socket, 200, asset.kind, &asset.body, extra).await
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
        assert_eq!(&*asset.body, include_bytes!("../assets/index.html"));
        let packed = Asset::find("/", Some("gzip")).unwrap();
        assert!(packed.gzip && packed.body.len() < asset.body.len());
        assert!(Asset::find("/missing", None).is_none());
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
        pub fn new(token: &str, authority: &str, users: &[AdminUser]) -> Self {
            Server(Auth::new(token.into(), [7; 32], authority.into(), users))
        }

        pub async fn read(&self, bytes: &[u8], authority: &str) -> Result<Read, (u16, String)> {
            let peer = SocketAddr::from(([127, 0, 0, 1], 1));
            let mut bytes = bytes;
            Ok(match read(&mut bytes, &self.0, peer, authority).await? {
                Incoming::Static(reply) => Read::Static(reply.status),
                Incoming::Asset(_) => Read::Asset,
                Incoming::Api(method, path, body) => Read::Api(method, path, body),
            })
        }

        pub async fn check(&self, authorization: Option<&str>) -> Option<AdminRole> {
            let peer = SocketAddr::from(([127, 0, 0, 1], 1));
            self.0.check(authorization, peer).await.ok()
        }
    }

    pub fn accepts_gzip(accept: Option<&str>) -> bool {
        super::accepts_gzip(accept)
    }
}
