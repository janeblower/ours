//! Adapt the TCP-backed TLS stream to the relay's socket and record I/O capabilities.

use std::io;
use std::ops::Range;
use std::task::{Context, Poll};

use ours_bufpool::{Buf, RecordRoom};
use ours_net_sys::ReadInto;
use ours_net_sys::stream::{ReadForm, ReadRanges, Splice, WriteForm, WriteFrom, WriteRecords};

use crate::KernelStream;

impl Splice for KernelStream {
    fn supports_vectored_writes(&self) -> bool {
        false
    }

    fn copy_buffer_size(&self) -> Option<usize> {
        self.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        #[cfg(feature = "unstable-ktls")]
        if self.kernel().1 {
            return ReadForm::KernelTls(self);
        }
        ReadForm::Ranges(self)
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        #[cfg(feature = "unstable-ktls")]
        if self.kernel().0 {
            return WriteForm::Raw(ours_net_sys::splice::Side::Tls(self));
        }
        if self.can_write_from() {
            WriteForm::Records(self)
        } else {
            WriteForm::Copy
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        self.take_pending()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, data: Vec<u8>) {
        self.put_back(data);
    }
}

impl ReadRanges for KernelStream {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        KernelStream::poll_read_ranges(self, cx, buf, data)
    }
}

impl WriteRecords for KernelStream {
    fn record_room(&mut self) -> RecordRoom {
        KernelStream::record_room(self).expect("records are taken while they can be written")
    }

    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        KernelStream::poll_write_records(self, cx, buf, records)
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        Some(self)
    }
}

impl WriteFrom for KernelStream {
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        read: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        KernelStream::poll_write_from(self, cx, read)
    }
}
