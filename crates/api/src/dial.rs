//! How a component opens connections: the dial module implements [`Dialer`], and the component
//! takes one from the factory it publishes without naming the module.

use std::io;
use std::sync::Arc;

use crate::adapter::BoxFuture;
use crate::dial_table::DialTable;
use crate::host::HostCell;
use crate::session::Metadata;
use crate::stream::Stream;
use crate::udp::UdpDialer;

/// Opens connections for one outbound or DNS transport: its `detour`, `netns`, bind addresses and
/// network strategy.
pub trait Dialer: UdpDialer {
    /// A stream to what `metadata` goes to.
    fn stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>>;

    /// The host's interfaces this dialer binds by, which an outbound hands out to be swapped on
    /// reload.
    fn host_cell(&self) -> &HostCell;

    /// Points the dialer at the outbounds a detour names, once the instance has built them and
    /// again on reload.
    fn set_table(&self, table: &Arc<DialTable>);
}
