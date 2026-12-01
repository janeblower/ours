//! Remote rule-sets (`route/rule/rule_set_remote.go` in sing-box 1.14.4): downloaded through an
//! outbound when they start, unless the cache file or `initial_path` holds them, then again every
//! `update_interval`, asking the server whether they changed since by their ETag.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::options::RuleSet as RuleSetOptions;
use ours_api::cache::{Cache, SavedRuleSet};
use ours_api::{Context, Outbound, Outbounds};
use ours_http::Client;
use ours_http_config::HTTPClient;
use ours_tls_options::Tls;
use tracing::{debug, error, info, warn};

use crate::rule_set::{Content, Format, TAG_PLACEHOLDER, hash};

/// sing-box's default `update_interval`.
const UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) struct Remote {
    url: String,
    initial_path: Option<PathBuf>,
    format: Format,
    pub interval: Duration,
    outbound: Arc<dyn Outbound>,
    pub client: Arc<Client>,
    etag: Mutex<String>,
    /// The hash of the rules last loaded, which a server without ETags sends again unchanged.
    digest: Mutex<Option<u64>>,
    cache: Mutex<Option<Arc<dyn Cache>>>,
    foreign: crate::rule_set::Foreign,
}

impl Remote {
    pub fn new(
        tag: &str,
        options: &RuleSetOptions,
        outbounds: &Outbounds<'_>,
        cx: &Context<'_>,
    ) -> Result<Remote, String> {
        let remote = &options.remote_options;
        if ours_http::Url::parse(&remote.url)?.https {
            Tls::of(cx.services)?.require_available()?;
        }
        // `resolveTransport`: the client the rule-set names, else the deprecated detour, else
        // the default client.
        let named = remote
            .http_client
            .as_ref()
            .filter(|client| !client.is_empty());
        let client = match (named, remote.download_detour.as_str()) {
            (Some(_), detour) if !detour.is_empty() => {
                return Err(
                    "`http_client` and `download_detour` name two ways to download: write one"
                        .to_string(),
                );
            }
            (Some(client), _) if !client.tag.is_empty() => Some(defined(&client.tag, cx)?),
            (Some(client), _) => Some(client.0.clone()),
            (None, "") => default_client(cx)?,
            (None, detour) => {
                let mut client = HTTPClient::default();
                client.dialer.detour = detour.to_string();
                Some(client)
            }
        };
        let (outbound, client) = match client {
            Some(client) => download_client(&client, outbounds, cx)?,
            None => (
                Arc::clone(outbounds.default),
                http_client(&HTTPClient::default(), cx)?,
            ),
        };
        let initial_path = match remote.initial_path.as_str() {
            "" => None,
            path => {
                let path = path.replace(TAG_PLACEHOLDER, tag);
                Some(std::path::absolute(&path).map_err(|error| format!("{path}: {error}"))?)
            }
        };
        let interval = u64::try_from(remote.update_interval.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map_or(UPDATE_INTERVAL, Duration::from_nanos);
        Ok(Remote {
            url: remote.url.replace(TAG_PLACEHOLDER, tag),
            initial_path,
            format: Format::of(options),
            interval,
            outbound,
            client: Arc::new(client),
            etag: Mutex::new(String::new()),
            digest: Mutex::new(None),
            cache: Mutex::new(None),
            foreign: crate::rule_set::Foreign::of(cx),
        })
    }

    fn cache(&self) -> Option<Arc<dyn Cache>> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Saves the rules in `cache` from now on; a reload that changed the cache file has the
    /// saved rules move there.
    pub fn attach_cache(&self, tag: &str, cache: Option<&Arc<dyn Cache>>) {
        let mut current = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current.as_ref().map(|c| Arc::as_ptr(c).cast::<()>())
            == cache.map(|c| Arc::as_ptr(c).cast::<()>())
        {
            return;
        }
        if let (Some(previous), Some(cache)) = (current.as_ref(), cache)
            && let Some(saved) = previous.load_rule_set(tag)
            && let Err(error) = cache.save_rule_set(tag, &saved)
        {
            error!("save rule-set cache: {error}");
        }
        *current = cache.cloned();
    }

    /// The rules to start with: those the cache file saved, else those of `initial_path`, else
    /// downloaded ones. Says when they were last downloaded, if they were.
    #[expect(
        clippy::disallowed_methods,
        reason = "rule set download times are compared with file times, the host's wall time"
    )]
    pub async fn initial(
        &self,
        tag: &str,
        client: &Client,
    ) -> Result<(Content, Option<SystemTime>), String> {
        if let Some(saved) = self.cache().and_then(|cache| cache.load_rule_set(tag)) {
            if saved.url != self.url {
                info!("cached rule-set was downloaded from another URL, will refetch");
            } else {
                match Content::load(&saved.content, &self.format, &self.foreign) {
                    Ok(content) => {
                        self.loaded(&saved.content);
                        *self
                            .etag
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = saved.etag;
                        return Ok((content, Some(saved.updated)));
                    }
                    Err(error) => warn!("restore cached rule-set, will refetch: {error}"),
                }
            }
        }
        if let Some(path) = &self.initial_path {
            let loaded = std::fs::read(path)
                .map_err(|error| format!("open {}: {error}", path.display()))
                .and_then(|bytes| {
                    let content = Content::load(&bytes, &self.format, &self.foreign)?;
                    self.loaded(&bytes);
                    Ok(content)
                });
            match loaded {
                Ok(content) => return Ok((content, None)),
                Err(error) => warn!("load initial rule-set from {}: {error}", path.display()),
            }
        }
        match self.fetch(tag, client).await {
            Ok(Some(content)) => Ok((content, Some(SystemTime::now()))),
            Ok(None) => Err("not modified, but nothing was loaded before".to_string()),
            Err(error) => Err(format!("initial rule-set: {tag}: {error}")),
        }
    }

    /// Downloads the rules; `None` when they have not changed.
    #[expect(
        clippy::disallowed_methods,
        reason = "rule set download times are compared with file times, the host's wall time"
    )]
    pub async fn fetch(&self, tag: &str, client: &Client) -> Result<Option<Content>, String> {
        debug!("updating rule-set {tag} from URL: {}", self.url);
        let etag = self
            .etag
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let headers: &[(&str, &str)] = if etag.is_empty() {
            &[]
        } else {
            &[("If-None-Match", &etag)]
        };
        const MAX_RULE_SET_BYTES: u64 = 32 << 20;
        let response = client
            .get_limited(
                self.outbound.as_ref(),
                &self.url,
                headers,
                MAX_RULE_SET_BYTES,
            )
            .await?;
        match response.status {
            200 => {}
            304 => {
                if let Some(cache) = self.cache()
                    && let Some(saved) = cache.load_rule_set(tag)
                {
                    let saved = SavedRuleSet {
                        updated: SystemTime::now(),
                        url: self.url.clone(),
                        ..saved
                    };
                    if let Err(error) = cache.save_rule_set(tag, &saved) {
                        error!("save rule-set updated time: {error}");
                    }
                }
                info!("update rule-set {tag}: not modified");
                return Ok(None);
            }
            _ => return Err(format!("unexpected status: {}", response.status_text)),
        }
        let content = if self.digest() == Some(hash(&response.body)) {
            None
        } else {
            let content = Content::load(&response.body, &self.format, &self.foreign)?;
            self.loaded(&response.body);
            Some(content)
        };
        let mut etag = self
            .etag
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(header) = response.header("Etag").filter(|etag| !etag.is_empty()) {
            *etag = header.to_string();
        }
        let saved = SavedRuleSet {
            content: response.body,
            updated: SystemTime::now(),
            etag: etag.clone(),
            url: self.url.clone(),
        };
        drop(etag);
        if let Some(cache) = self.cache()
            && let Err(error) = cache.save_rule_set(tag, &saved)
        {
            error!("save rule-set cache: {error}");
        }
        if content.is_some() {
            info!("updated rule-set {tag}");
        } else {
            info!("update rule-set {tag}: not modified");
        }
        Ok(content)
    }

    fn digest(&self) -> Option<u64> {
        *self
            .digest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn loaded(&self, rules: &[u8]) {
        *self
            .digest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hash(rules));
    }
}

/// The HTTP clients of the configuration being built, which the router's unit publishes for its
/// remote rule-sets.
#[derive(Default)]
pub struct Clients {
    /// `route.default_http_client`, else the first of `http_clients`.
    default: Option<String>,
    defined: Vec<ours_http_config::HTTPClient>,
}

impl Clients {
    pub fn of(default: Option<&String>, defined: &[ours_http_config::HTTPClient]) -> Clients {
        let default = default.filter(|tag| !tag.is_empty()).cloned();
        Clients {
            default: default.or_else(|| defined.first().map(|client| client.tag.clone())),
            defined: defined.to_vec(),
        }
    }
}

fn clients(cx: &Context<'_>) -> Arc<Clients> {
    cx.services.get().unwrap_or_default()
}

/// None for the default outbound with the default TLS options.
fn default_client(cx: &Context<'_>) -> Result<Option<HTTPClient>, String> {
    match &clients(cx).default {
        Some(tag) => defined(tag, cx).map(Some),
        None => Ok(None),
    }
}

fn defined(tag: &str, cx: &Context<'_>) -> Result<HTTPClient, String> {
    let clients = clients(cx);
    let client = clients
        .defined
        .iter()
        .find(|client| client.tag == tag)
        .ok_or_else(|| format!("http_client not found: {tag}"))?;
    Ok(client.options().0)
}

/// The outbound the client's requests go through and the client itself. Its HTTP/2 and HTTP/3
/// fall back to HTTP/1.1, the one this client speaks, unless told not to.
fn download_client(
    client: &HTTPClient,
    outbounds: &Outbounds<'_>,
    cx: &Context<'_>,
) -> Result<(Arc<dyn Outbound>, Client), String> {
    let mut dialer = client.dialer.clone();
    let detour = std::mem::take(&mut dialer.detour);
    if dialer != Default::default() {
        return Err(
            "http_client: dialer options other than detour are not implemented yet".to_string(),
        );
    }
    if client.version != 1 && client.disable_version_fallback {
        return Err(format!(
            "http_client: HTTP/{} is not implemented yet",
            client.version
        ));
    }
    let outbound = if detour.is_empty() {
        Arc::clone(outbounds.default)
    } else {
        detour_outbound(&detour, outbounds)?
    };
    Ok((outbound, http_client(client, cx)?))
}

fn http_client(client: &HTTPClient, cx: &Context<'_>) -> Result<Client, String> {
    match client.engine.as_str() {
        "" | "go" => {}
        "apple" => return Err("apple HTTP engine is not supported on this platform".to_string()),
        engine => return Err(format!("unknown HTTP engine: {engine}")),
    }
    let mut tls = client.tls.tls.clone().unwrap_or_default();
    tls.enabled = true;
    let tls = Tls::of(cx.services)?.http(&tls)?;
    let mut headers: Vec<_> = client
        .headers
        .iter()
        .flat_map(|(name, values)| {
            values
                .iter()
                .map(move |value| (name.clone(), value.clone()))
        })
        .collect();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("User-Agent".to_string(), ours_http::USER_AGENT.to_string()));
    }
    Ok(Client::new(tls, headers))
}

fn detour_outbound(tag: &str, outbounds: &Outbounds<'_>) -> Result<Arc<dyn Outbound>, String> {
    outbounds
        .tagged
        .get(tag)
        .cloned()
        .ok_or_else(|| format!("outbound detour not found: {tag}"))
}
