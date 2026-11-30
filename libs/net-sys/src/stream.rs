//! I/O capabilities for streams carried over sockets.
//!
//! A relay moves data between two streams in one of a few buffer forms: each end says in which
//! form it can give or take data now, and the relay picks its path for the pair. A layer that
//! passes the bytes of the stream under it on as they are offers that stream's forms (those it
//! lets through, once it holds nothing of its own); a layer that changes them offers forms of
//! its own, or plain copy.

use std::io;
use std::ops::Range;
use std::task::{Context, Poll};

use bytes::Bytes;
use ours_bufpool::{Buf, RecordRoom};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ReadInto;
use crate::splice::Side;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// The form in which a stream gives what it reads.
pub enum ReadForm<'a> {
    /// A socket that splice can read from: nothing of the protocol is left in this direction.
    Raw(Side<'a>),
    /// Pieces the stream already holds, handed over as they are.
    Pieces(&'a mut dyn ReadPieces),
    /// Reads into the caller's buffer, leaving the data where it lies there (TLS records opened
    /// in place).
    Ranges(&'a mut dyn ReadRanges),
    /// TLS the kernel opens: spliced to a raw side, read as ranges otherwise.
    #[cfg(feature = "unstable-ktls")]
    KernelTls(&'a mut dyn crate::splice::KernelTls),
    /// Only through `AsyncRead`, into a buffer of the caller's.
    Copy,
}

/// The form in which a stream takes what is written to it.
pub enum WriteForm<'a> {
    /// A socket that splice can write to: the protocol has nothing more to add in this direction.
    Raw(Side<'a>),
    /// Takes a buffer of the caller's whole, with room in front for its framing.
    Owned(&'a mut dyn WriteOwned),
    /// Seals TLS records where they lie, in a buffer laid out with room for them.
    Records(&'a mut dyn WriteRecords),
    /// Only through `AsyncWrite`, copied from a buffer of the caller's.
    Copy,
}

impl<'a> ReadForm<'a> {
    /// The socket to splice from, if the form has one.
    pub fn side(self) -> Option<Side<'a>> {
        match self {
            ReadForm::Raw(side) => Some(side),
            #[cfg(feature = "unstable-ktls")]
            ReadForm::KernelTls(tls) => Some(Side::Tls(tls)),
            _ => None,
        }
    }

    /// The form to read in when the other end takes no raw side.
    pub fn unless_spliced(self) -> ReadForm<'a> {
        match self {
            ReadForm::Raw(_) => ReadForm::Copy,
            #[cfg(feature = "unstable-ktls")]
            ReadForm::KernelTls(tls) => ReadForm::Ranges(tls),
            form => form,
        }
    }

    /// Only the raw side, for a layer that lets nothing else of the stream under it through.
    pub fn raw_only(self) -> ReadForm<'a> {
        match self.side() {
            Some(side) => ReadForm::Raw(side),
            None => ReadForm::Copy,
        }
    }
}

impl<'a> WriteForm<'a> {
    /// The socket to splice to, if the form has one.
    pub fn side(self) -> Option<Side<'a>> {
        match self {
            WriteForm::Raw(side) => Some(side),
            _ => None,
        }
    }

    /// Only the raw side, for a layer that lets nothing else of the stream under it through.
    pub fn raw_only(self) -> WriteForm<'a> {
        match self {
            WriteForm::Raw(side) => WriteForm::Raw(side),
            _ => WriteForm::Copy,
        }
    }
}

/// See [`ReadForm::Pieces`].
pub trait ReadPieces {
    /// The next piece; an empty one is the end of the stream. `None` when this read has to go
    /// through `AsyncRead` after all.
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>>;
}

/// See [`ReadForm::Ranges`].
pub trait ReadRanges {
    /// Reads into `buf`, pushing the ranges of it that hold data to `data`; ready with how much
    /// of `buf` was used, 0 at the end.
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>>;
}

/// A writer that frames data in a buffer of its own, into which a source can be read directly.
pub trait WriteFrom {
    /// Writes data that `read` puts straight into the writer's buffer. Ready with how much
    /// `read` gave (0 at the end of its source), `None` when it had nothing yet; Pending while
    /// the writer cannot take data.
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        read: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>>;
}

/// See [`WriteForm::Owned`].
pub trait WriteOwned {
    /// Room the buffer needs in front of its data.
    fn headroom(&self) -> usize;

    /// Takes `buf`, its data after at least [`WriteOwned::headroom`] bytes of room, as the next
    /// write; until the writer can take it, `buf` stays with the caller.
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>>;

    /// The writer's own buffer, if a source can also be read straight into it.
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        None
    }
}

/// See [`WriteForm::Records`].
pub trait WriteRecords {
    /// How buffers for [`WriteRecords::poll_write_records`] are laid out.
    fn record_room(&mut self) -> RecordRoom;

    /// Takes `buf` holding the plaintext of `records`, laid out as
    /// [`WriteRecords::record_room`] says, and sends it sealed in place; until the writer can take
    /// it, `buf` stays with the caller.
    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>>;

    /// The records to read a source straight into, if this layer lets that through.
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom>;
}

/// A protocol stream whose directions can each be handed to splice once the protocol has
/// nothing more to do in them: a header read or written, a handshake done, Vision gone direct.
pub trait Splice: AsyncStream + std::any::Any {
    /// Whether the relay can advertise vectored writes for this stream.
    fn supports_vectored_writes(&self) -> bool {
        self.is_write_vectored()
    }

    /// Preferred plaintext copy size for framed protocols. The relay bounds this to 256 KiB.
    fn copy_buffer_size(&self) -> Option<usize> {
        None
    }

    /// The form reads take now.
    fn read_form(&mut self) -> ReadForm<'_>;

    /// The form writes take now.
    fn write_form(&mut self) -> WriteForm<'_>;

    /// Data already read in the process and not yet returned; called once reads go to splice.
    fn take_read_pending(&mut self) -> Vec<u8>;

    /// Bytes the protocol still has to send before anything else; called once writes go to
    /// splice.
    fn take_write_head(&mut self) -> Vec<u8>;

    /// Has `data` read again before anything else, for sniffing.
    fn put_back(&mut self, data: Vec<u8>);
}
