//! The DNS client across restarts: answers kept with `store_dns`, rejected responses with
//! `store_rdrc`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ours_api::BoxFuture;
use ours_api::cache::Cache;
use ours_config::options::CacheFileOptions;
use ours_mod_cache::CacheFile;
use ours_mod_dns::client::{Checker, Client, ClientOptions, Error, QueryOptions, Server};
use ours_mod_dns::message::TYPE_A;
use ours_mod_dns::{Message, Name, Question, Transport, response};

struct Counting(AtomicUsize);

impl Transport for Counting {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "test"
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            let n = self.0.fetch_add(1, Ordering::SeqCst) as u8 + 1;
            Ok(response::addresses(
                query.id,
                &query.questions[0],
                &[IpAddr::from([192, 0, 2, n])],
                60,
            ))
        })
    }
}

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ours-dns-client-cache-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn cache(path: &Path, store_dns: bool, store_rdrc: bool) -> Arc<dyn Cache> {
    let options = CacheFileOptions {
        enabled: true,
        path: path.display().to_string(),
        store_dns,
        store_rdrc,
        ..Default::default()
    };
    CacheFile::open(&options, None).unwrap()
}

/// A client started on `cache`, as a start of the process would, with its one server.
fn started(
    cache: &Arc<dyn Cache>,
    transport: &Arc<Counting>,
    restorable: bool,
) -> (Arc<Client>, Server) {
    let client = Client::new(ClientOptions {
        timeout: None,
        disable_cache: false,
        disable_expire: false,
        optimistic: None,
        cache_capacity: 0,
        client_subnet: None,
    });
    let server = Server::new(Arc::clone(transport) as _);
    let servers = HashMap::from([("test".to_string(), server.clone())]);
    client.attach_cache(Some(cache), &servers, &|_| restorable);
    (client, server)
}

fn query() -> Message {
    Message {
        id: 1,
        ..Message::query(Question::new(Name::parse("a.example").unwrap(), TYPE_A))
    }
}

#[tokio::test]
async fn answers_outlive_a_restart_with_store_dns() {
    let path = directory("answers");
    let transport = Arc::new(Counting(AtomicUsize::new(0)));
    let first = cache(&path, true, false);
    let (client, server) = started(&first, &transport, true);
    let answer = client
        .exchange(0, &server, &query(), &QueryOptions::default(), None)
        .await
        .unwrap();
    drop((client, server, first));

    let second = cache(&path, true, false);
    let (client, server) = started(&second, &transport, true);
    let cached = client
        .exchange(0, &server, &query(), &QueryOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(cached.addresses(), answer.addresses());
    assert!(cached.answers[0].ttl <= 60);
    assert_eq!(
        transport.0.load(Ordering::SeqCst),
        1,
        "answered from the cache file"
    );
    drop((client, server, second));

    let third = cache(&path, true, false);
    let (client, server) = started(&third, &transport, false);
    client
        .exchange(0, &server, &query(), &QueryOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(
        transport.0.load(Ordering::SeqCst),
        2,
        "a server a reload replaced takes nothing"
    );
}

#[tokio::test]
async fn rejections_outlive_a_restart_with_store_rdrc() {
    let path = directory("rdrc");
    let transport = Arc::new(Counting(AtomicUsize::new(0)));
    let reject: Checker = Arc::new(|_: &Message| false);
    let first = cache(&path, false, true);
    let (client, server) = started(&first, &transport, true);
    let exchange = |client: Arc<Client>, server: Server| {
        let reject = Arc::clone(&reject);
        async move {
            client
                .exchange(0, &server, &query(), &QueryOptions::default(), Some(reject))
                .await
                .unwrap_err()
        }
    };
    assert!(matches!(
        exchange(Arc::clone(&client), server.clone()).await,
        Error::Rejected { cached: false }
    ));
    assert!(matches!(
        exchange(Arc::clone(&client), server.clone()).await,
        Error::Rejected { cached: true }
    ));
    assert_eq!(transport.0.load(Ordering::SeqCst), 1);
    drop((client, server, first));

    let second = cache(&path, false, true);
    let (client, server) = started(&second, &transport, true);
    assert!(matches!(
        exchange(Arc::clone(&client), server.clone()).await,
        Error::Rejected { cached: true }
    ));
    assert_eq!(
        transport.0.load(Ordering::SeqCst),
        1,
        "remembered across the restart"
    );
    client.forget_rejections("test");
    assert!(matches!(
        exchange(Arc::clone(&client), server.clone()).await,
        Error::Rejected { cached: false }
    ));
    drop((client, server, second));

    // sing-box drops stored rejections at start when it stores answers.
    let third = cache(&path, true, true);
    let (client, server) = started(&third, &transport, true);
    assert!(matches!(
        exchange(client, server).await,
        Error::Rejected { cached: false }
    ));
    assert_eq!(transport.0.load(Ordering::SeqCst), 3);
}
