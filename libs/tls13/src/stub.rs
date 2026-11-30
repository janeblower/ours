//! The stream type without TLS: uninhabited, so the splice interface stays without an
//! implementation behind it.

use std::convert::Infallible;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

pub struct NoTlsStream<S> {
    never: Infallible,
    stream: PhantomData<S>,
}

pub type KernelStream = NoTlsStream<TcpStream>;

impl<S> NoTlsStream<S> {
    /// No value of this type exists, so anything holding one is unreachable.
    pub fn unreachable(&self) -> ! {
        match self.never {}
    }
    pub fn get_ref(&self) -> &S {
        match self.never {}
    }
    pub fn kernel(&self) -> (bool, bool) {
        match self.never {}
    }
    pub fn take_pending(&mut self) -> Vec<u8> {
        match self.never {}
    }
    pub fn take_raw(&mut self) -> Vec<u8> {
        match self.never {}
    }
    pub fn put_back(&mut self, _bytes: Vec<u8>) {
        match self.never {}
    }
    pub fn has_unsent(&self) -> bool {
        match self.never {}
    }
    pub fn can_kernel_tx(&self) -> bool {
        match self.never {}
    }
    pub fn copy_buffer_size(&self) -> Option<usize> {
        match self.never {}
    }
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self.never {}
    }
    pub fn cipher_suite(&self) -> Option<u16> {
        match self.never {}
    }
    pub fn server_name(&self) -> Option<&str> {
        match self.never {}
    }
    pub fn poll_kernel(
        &mut self,
        _cx: &mut Context<'_>,
        _tx: bool,
        _rx: bool,
    ) -> Poll<io::Result<()>> {
        match self.never {}
    }
    pub fn poll_read_ranges(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
        _data: &mut Vec<std::ops::Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        match self.never {}
    }
    pub fn can_write_from(&self) -> bool {
        match self.never {}
    }
    pub fn poll_write_from(
        &mut self,
        _cx: &mut Context<'_>,
        _read: &mut dyn ours_net_sys::ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        match self.never {}
    }
    pub fn record_room(&self) -> Option<ours_bufpool::RecordRoom> {
        match self.never {}
    }
    pub fn poll_write_records(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut Option<ours_bufpool::Buf>,
        _records: &[std::ops::Range<usize>],
    ) -> Poll<io::Result<()>> {
        match self.never {}
    }
    pub fn poll_write_raw(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.never {}
    }
}

impl KernelStream {
    pub fn into_kernel(self) -> Result<Box<Self>, Self> {
        match self.never {}
    }
}

impl<S: Unpin> AsyncRead for NoTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.never {}
    }
}

impl<S: Unpin> AsyncWrite for NoTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.never {}
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.never {}
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.never {}
    }
}

impl ours_net_sys::stream::Splice for KernelStream {
    fn read_form(&mut self) -> ours_net_sys::stream::ReadForm<'_> {
        match self.never {}
    }

    fn write_form(&mut self) -> ours_net_sys::stream::WriteForm<'_> {
        match self.never {}
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        match self.never {}
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        match self.never {}
    }

    fn put_back(&mut self, _data: Vec<u8>) {
        match self.never {}
    }
}

impl ours_net_sys::stream::ReadRanges for KernelStream {
    fn poll_read_ranges(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
        _data: &mut Vec<std::ops::Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        match self.never {}
    }
}

impl ours_net_sys::stream::WriteRecords for KernelStream {
    fn record_room(&mut self) -> ours_bufpool::RecordRoom {
        match self.never {}
    }

    fn poll_write_records(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut Option<ours_bufpool::Buf>,
        _records: &[std::ops::Range<usize>],
    ) -> Poll<io::Result<()>> {
        match self.never {}
    }

    fn write_from(&mut self) -> Option<&mut dyn ours_net_sys::stream::WriteFrom> {
        match self.never {}
    }
}
