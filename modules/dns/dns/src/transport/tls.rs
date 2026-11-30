//! DNS-over-TLS reuses the length-framed connection pool.
use super::{Address, Tcp};
use crate::dialer::Dialer;
use ours_api::{DnsContext, Outbounds};
use ours_dns_types::options::RemoteTLSDNSServerOptions;
use std::sync::Arc;
pub(super) fn build(
    tag: &str,
    options: &RemoteTLSDNSServerOptions,
    outbounds: &Outbounds<'_>,
    namespaces: &ours_net_sys::netns::Namespaces,
    context: &DnsContext,
) -> Result<Tcp, String> {
    let address = Address::new(&options.remote, 853, context)?;
    let mut tls = options.tls.tls.clone().unwrap_or_default();
    tls.enabled = true;
    let client = ours_tls_options::Tls::of(&context.services)?.client(
        &tls,
        options
            .remote
            .address
            .server
            .trim_start_matches('[')
            .trim_end_matches(']'),
    )?;
    let mut tcp = Tcp::new(
        tag,
        address,
        Arc::new(Dialer::new(
            &options.remote.local.dialer,
            outbounds,
            namespaces,
            &context.services,
        )?),
    );
    tcp.tls = Some(client);
    Ok(tcp)
}
