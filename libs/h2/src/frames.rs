//! DATA frames read straight into the buffer the connection's I/O seals its records in.
use crate::Error;
use crate::conn::Shared;
use crate::frame::{self, HEADER_LEN, Head};
use ours_bufpool::{Buf, RecordRoom};
use std::io::{self, IoSliceMut};
use std::ops::Range;
use std::sync::Arc;

/// The most records one buffer holds.
pub(crate) const MAX_RECORDS: usize = 16;

/// The most frames one buffer holds.
const MAX_FRAMES: usize = 3 * MAX_RECORDS;

/// The most pieces data is read into: a frame's data is cut where a record ends.
const MAX_PIECES: usize = MAX_RECORDS + MAX_FRAMES;

/// The most room a message's prefix may ask for.
pub(crate) const MAX_FRONT: usize = 64;

/// Room for one write: messages of DATA frames laid out in the records of the connection's I/O
/// (see [`crate::Io::record_room`]) with the stream's and the connection's windows taken for
/// them. Data read into them goes out without a copy; what is not sent gives the windows back.
///
/// The records carry the same bytes a copying writer would put there: frames of the size the
/// peer allows run on across full records, their headers wherever one ends. Only a message
/// starts a record, so the room left by a prefix shorter than `front` is cut from the front of
/// that record.
pub struct Frames {
    shared: Arc<Shared>,
    id: u32,
    buf: Option<Buf>,
    room: RecordRoom,
    frames: [Frame; MAX_FRAMES],
    count: usize,
    front: usize,
    /// Window taken and not yet handed back or sent.
    credit: usize,
    filled: usize,
}

/// A frame's place, in bytes of plaintext counted over the records of the buffer.
#[derive(Clone, Copy, Default)]
struct Frame {
    /// Where its header goes when the message's prefix takes all the room in front.
    head: usize,
    /// Where its data goes.
    data: usize,
    end: usize,
    /// It starts a message.
    first: bool,
}

/// Lays out frames over `count` records of `room`: messages of at most `message` bytes, each
/// starting a record with `front` bytes of room before its data, in frames of at most
/// `peer_max_frame` bytes, taking at most `credit` bytes of window. Returns the frames placed
/// and the window they take.
fn place(
    room: &RecordRoom,
    peer_max_frame: usize,
    message: usize,
    front: usize,
    buf: usize,
    mut credit: usize,
    frames: &mut [Frame; MAX_FRAMES],
) -> (usize, usize) {
    let stride = room.head + room.max + room.tail;
    let records = room.count.min(MAX_RECORDS).min(buf / stride);
    // A message fills whole records, or one record in part when it is smaller than one.
    let group = if message >= room.max {
        message / room.max * room.max
    } else {
        message + HEADER_LEN
    };
    let end = records * room.max;
    let mut count = 0;
    let mut taken = 0;
    let mut start = 0;
    'messages: while start < end && count < MAX_FRAMES {
        let limit = (start + group).min(end);
        let mut head = start;
        while head + HEADER_LEN + if head == start { front } else { 0 } < limit
            && count < MAX_FRAMES
        {
            let first = head == start;
            let pre = if first { front } else { 0 };
            if credit <= pre {
                break 'messages;
            }
            let data = head + HEADER_LEN + pre;
            let frame_end = (head + HEADER_LEN + peer_max_frame)
                .min(limit)
                .min(data.saturating_add(credit - pre));
            frames[count] = Frame {
                head,
                data,
                end: frame_end,
                first,
            };
            count += 1;
            credit -= frame_end - head - HEADER_LEN;
            taken += frame_end - head - HEADER_LEN;
            head = frame_end;
        }
        start += group.div_ceil(room.max) * room.max;
    }
    (count, taken)
}

/// How much window the frames of one buffer can use, and how much one whole message uses.
pub(crate) fn capacity(
    room: &RecordRoom,
    peer_max_frame: u32,
    message: usize,
    front: usize,
    buf: usize,
) -> (usize, usize) {
    let stride = room.head + room.max + room.tail;
    let records = if message >= room.max {
        message / room.max
    } else {
        1
    };
    let mut frames = [Frame::default(); MAX_FRAMES];
    let all = place(
        room,
        peer_max_frame as usize,
        message,
        front,
        buf,
        usize::MAX,
        &mut frames,
    )
    .1;
    let one = place(
        room,
        peer_max_frame as usize,
        message,
        front,
        buf.min(records * stride),
        usize::MAX,
        &mut frames,
    )
    .1;
    (all, one)
}

impl Frames {
    /// Lays out frames using `credit` bytes of window in `buf`: messages of at most `message`
    /// bytes, each with `front` bytes of room before its data. `credit` is more than `front`
    /// and at most [`capacity`].
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a distinct piece of per-call state; a bundling struct would only restate them"
    )]
    pub(crate) fn new(
        shared: Arc<Shared>,
        id: u32,
        mut buf: Buf,
        room: &RecordRoom,
        peer_max_frame: u32,
        message: usize,
        front: usize,
        credit: usize,
    ) -> Frames {
        buf.reset(0);
        buf.commit(buf.capacity());
        let mut frames = [Frame::default(); MAX_FRAMES];
        let (count, _) = place(
            room,
            peer_max_frame as usize,
            message,
            front,
            buf.capacity(),
            credit,
            &mut frames,
        );
        Frames {
            shared,
            id,
            buf: Some(buf),
            room: *room,
            frames,
            count,
            front,
            credit,
            filled: 0,
        }
    }

    /// Where byte `at` of the plaintext lies in the buffer.
    fn at(&self, at: usize) -> usize {
        at / self.room.max * (self.room.head + self.room.max + self.room.tail)
            + self.room.head
            + at % self.room.max
    }

    /// Reads data into the frames with `read`, which fills the slices it is handed in order,
    /// as `readv` does, and returns how much it put there. Returns what `read` did.
    pub fn read(
        &mut self,
        read: impl FnOnce(&mut [IoSliceMut<'_>]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let mut pieces: [Range<usize>; MAX_PIECES] = std::array::from_fn(|_| 0..0);
        let mut count = 0;
        for frame in &self.frames[..self.count] {
            let mut at = frame.data;
            while at < frame.end {
                let end = frame.end.min((at / self.room.max + 1) * self.room.max);
                pieces[count] = self.at(at)..self.at(end - 1) + 1;
                count += 1;
                at = end;
            }
        }
        let buf = self.buf.as_mut().expect("frames not yet sent");
        let mut rest: &mut [u8] = buf;
        let mut taken = 0;
        let mut slices: [IoSliceMut<'_>; MAX_PIECES] = std::array::from_fn(|index| {
            if index >= count {
                return IoSliceMut::new(&mut []);
            }
            let piece = &pieces[index];
            let (_, tail) = std::mem::take(&mut rest).split_at_mut(piece.start - taken);
            let (data, after) = tail.split_at_mut(piece.len());
            taken = piece.end;
            rest = after;
            IoSliceMut::new(data)
        });
        let n = read(&mut slices[..count])?;
        let room = self.frames[..self.count]
            .iter()
            .map(|frame| frame.end - frame.data)
            .sum::<usize>();
        assert!(n <= room, "read more than the frames hold");
        self.filled = n;
        Ok(n)
    }

    /// Writes `bytes` from byte `at` of the plaintext on, across the end of a record.
    fn put(&self, buf: &mut [u8], mut at: usize, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let n = bytes.len().min(self.room.max - at % self.room.max);
            let start = self.at(at);
            buf[start..start + n].copy_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            at += n;
        }
    }

    /// Writes the frame headers and, before the data of each message, the prefix `prefix`
    /// puts at the start of the room it is handed for a message of the given length, returning
    /// its length (at most the room in front): the plaintext of each record, and the window
    /// it uses.
    pub(crate) fn finish(
        &mut self,
        prefix: &mut dyn FnMut(usize, &mut [u8]) -> usize,
    ) -> (Buf, Vec<Range<usize>>, usize) {
        let mut buf = self.buf.take().expect("frames not yet sent");
        let mut lens = [0; MAX_FRAMES];
        let mut left = self.filled;
        let mut used = 0;
        for (len, frame) in lens.iter_mut().zip(&self.frames[..self.count]) {
            *len = left.min(frame.end - frame.data);
            left -= *len;
        }
        let mut records: Vec<Range<usize>> = Vec::with_capacity(MAX_RECORDS);
        let mut index = 0;
        while index < self.count && lens[index] > 0 {
            let first = index;
            let mut last = index + 1;
            while last < self.count && !self.frames[last].first && lens[last] > 0 {
                last += 1;
            }
            let message = lens[first..last].iter().sum::<usize>();
            let mut scratch = [0; MAX_FRONT];
            let before = prefix(message, &mut scratch[..self.front]);
            assert!(before <= self.front, "prefix larger than the room in front");
            let gap = self.front - before;
            let start = self.frames[first].head + gap;
            for (at, &len) in lens.iter().enumerate().take(last).skip(first) {
                let frame = self.frames[at];
                let (head, extra) = if at == first {
                    (start, before)
                } else {
                    (frame.head, 0)
                };
                let head_bytes = Head {
                    len: (extra + len) as u32,
                    kind: frame::DATA,
                    flags: 0,
                    stream: self.id,
                }
                .encode();
                self.put(&mut buf, head, &head_bytes);
            }
            self.put(&mut buf, start + HEADER_LEN, &scratch[..before]);
            used += before + message;
            let end = self.frames[last - 1].data + lens[last - 1];
            let mut at = start;
            while at < end {
                let record_end = end.min((at / self.room.max + 1) * self.room.max);
                records.push(self.at(at)..self.at(record_end - 1) + 1);
                at = record_end;
            }
            index = last;
        }
        self.credit -= used;
        (buf, records, used)
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        if self.credit > 0 {
            self.shared
                .lock()
                .unreserve(self.id, std::mem::take(&mut self.credit));
        }
    }
}

/// Queues what `frames` read, each message behind the prefix `prefix` writes; the window left
/// over goes back.
pub(crate) fn send(
    mut frames: Frames,
    prefix: &mut dyn FnMut(usize, &mut [u8]) -> usize,
) -> Result<(), Error> {
    if frames.filled == 0 {
        return Ok(());
    }
    let (buf, records, used) = frames.finish(prefix);
    let unused = std::mem::take(&mut frames.credit);
    let mut state = frames.shared.lock();
    state.push_records(frames.id, buf, records, used, unused)
}
