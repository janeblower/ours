//! Packet and stream buffers with room in front, taken from and returned to a pool.
//!
//! Protocols wrap data in headers. A buffer that keeps free space before the data lets every
//! layer write its header in place instead of copying the payload into a larger buffer, and a
//! pool keeps the allocator out of the data path. A buffer goes back to its pool when dropped,
//! so a connection holds one only while it moves data.

use std::cell::RefCell;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// A fixed-size byte buffer: `headroom` free bytes, then the data, then free space for more.
pub struct Buf {
    storage: Box<[u8]>,
    start: usize,
    end: usize,
    pool: Option<Home>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Buf>() == 56);

/// The buffer has no room for the bytes asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRoom;

impl fmt::Display for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no room left in the buffer")
    }
}

impl std::error::Error for NoRoom {}

impl Buf {
    /// A buffer outside any pool.
    pub fn new(capacity: usize, headroom: usize) -> Self {
        assert!(headroom <= capacity, "headroom larger than the buffer");
        Buf {
            storage: vec![0; capacity].into_boxed_slice(),
            start: headroom,
            end: headroom,
            pool: None,
        }
    }

    pub fn capacity(&self) -> usize {
        self.storage.len()
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Free bytes before the data.
    pub fn headroom(&self) -> usize {
        self.start
    }

    /// Free bytes after the data.
    pub fn tailroom(&self) -> usize {
        self.storage.len() - self.end
    }

    /// The free space after the data, to read into; [`Buf::commit`] then adds what was read.
    pub fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.end..]
    }

    pub fn commit(&mut self, count: usize) {
        assert!(
            count <= self.tailroom(),
            "committed more than the free space"
        );
        self.end += count;
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), NoRoom> {
        let space = self.spare_mut().get_mut(..bytes.len()).ok_or(NoRoom)?;
        space.copy_from_slice(bytes);
        self.end += bytes.len();
        Ok(())
    }

    /// Writes `bytes` in front of the data, into the headroom.
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), NoRoom> {
        let start = self.start.checked_sub(bytes.len()).ok_or(NoRoom)?;
        self.storage[start..self.start].copy_from_slice(bytes);
        self.start = start;
        Ok(())
    }

    /// Drops `count` bytes from the front of the data, as after parsing a header.
    pub fn advance(&mut self, count: usize) {
        assert!(count <= self.len(), "advanced past the data");
        self.start += count;
    }

    pub fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.end = self.start + len;
        }
    }

    /// Empties the buffer and gives it `headroom` free bytes in front again.
    pub fn reset(&mut self, headroom: usize) {
        assert!(
            headroom <= self.storage.len(),
            "headroom larger than the buffer"
        );
        self.start = headroom;
        self.end = headroom;
    }
}

impl AsRef<[u8]> for Buf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Deref for Buf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.storage[self.start..self.end]
    }
}

impl DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.start..self.end]
    }
}

impl fmt::Debug for Buf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buf")
            .field("len", &self.len())
            .field("headroom", &self.headroom())
            .field("tailroom", &self.tailroom())
            .finish()
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        if let Some(home) = self.pool.take() {
            home.give_back(std::mem::take(&mut self.storage));
        }
    }
}

/// Room in front of a packet for the headers of the protocols that carry it.
pub const PACKET_HEADROOM: usize = 128;

/// Datagrams up to this size, which is nearly all of them, take a small buffer.
const SMALL_PACKET: usize = 2048;

const MAX_PACKET: usize = 65535;

fn small_packet_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(PACKET_HEADROOM + SMALL_PACKET, PACKET_HEADROOM, 256))
}

fn large_packet_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(PACKET_HEADROOM + MAX_PACKET, PACKET_HEADROOM, 4))
}

/// A buffer with [`PACKET_HEADROOM`] in front and room for `len` bytes, from the pool of the
/// smallest size that fits.
pub fn packet_buf(len: usize) -> Buf {
    if len <= SMALL_PACKET {
        small_packet_pool().get()
    } else {
        large_packet_pool().get()
    }
}

/// Free buffers kept for reuse, with the fewest there were since the last [`Spare::trim`]: that
/// many were not needed in the meantime.
struct Spare<T> {
    free: Vec<T>,
    unused: usize,
}

impl<T> Spare<T> {
    const fn new() -> Self {
        Spare {
            free: Vec::new(),
            unused: 0,
        }
    }

    fn take(&mut self, index: usize) -> T {
        let taken = self.free.swap_remove(index);
        self.unused = self.unused.min(self.free.len());
        taken
    }

    fn pop(&mut self) -> Option<T> {
        let taken = self.free.pop();
        self.unused = self.unused.min(self.free.len());
        taken
    }

    fn trim(&mut self) {
        let keep = self.free.len() - self.unused.min(self.free.len());
        self.free.truncate(keep);
        self.unused = self.free.len();
    }

    fn clear(&mut self) {
        *self = Spare::new();
    }
}

/// One pool's free buffers on one thread, and how many this thread took less how many it returned.
struct Slot {
    spare: Spare<Box<[u8]>>,
    taken: isize,
}

/// The buffers a thread keeps: shards run one per thread and a buffer is mostly returned on the
/// shard that took it, so each thread keeps its own and none waits for a lock. One returned on
/// another thread goes to the taker's [`Inbox`]: a connection driven on one shard and relayed
/// on another takes its buffers on one and drops them on the other, and freeing them there
/// would leave the taker allocating, and faulting in, fresh ones all the time.
struct Cache {
    vecs: Spare<Vec<u8>>,
    slots: Vec<Slot>,
    trimmed: usize,
    inbox: Option<Arc<Inbox>>,
}

/// Buffers other threads gave back to a thread, which takes them in when its own run out.
#[derive(Default)]
struct Inbox {
    returned: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    buffers: Vec<Returned>,
    bytes: usize,
}

struct Returned {
    pool: u32,
    max_cached: u32,
    /// Empty for a buffer the inbox had no room for: its taker counts it until it hears of it.
    storage: Box<[u8]>,
}

/// The most bytes of buffers an inbox holds; more given back are freed.
const INBOX_BYTES: usize = 2 * 1024 * 1024;

impl Inbox {
    fn put(&self, mut returned: Returned) {
        let mut queue = lock(&self.returned);
        let mut freed = Box::default();
        if queue.bytes + returned.storage.len() <= INBOX_BYTES {
            queue.bytes += returned.storage.len();
        } else {
            freed = std::mem::take(&mut returned.storage);
        }
        queue.buffers.push(returned);
        drop(queue);
        drop(freed);
    }
}

impl Cache {
    /// The cache, after freeing everything when [`trim_all`] was called since it last looked.
    fn current(&mut self) -> &mut Self {
        let requested = TRIM_ALL.load(Ordering::Relaxed);
        if requested != self.trimmed {
            self.trimmed = requested;
            self.vecs.clear();
            self.slots.iter_mut().for_each(|slot| slot.spare.clear());
            if let Some(inbox) = &self.inbox {
                let queue = std::mem::take(&mut *lock(&inbox.returned));
                for returned in queue.buffers {
                    if let Some(slot) = self.slots.get_mut(returned.pool as usize) {
                        slot.taken -= 1;
                    }
                }
            }
        }
        self
    }

    fn inbox(&mut self) -> &Arc<Inbox> {
        self.inbox.get_or_insert_with(Arc::default)
    }

    fn owns(&self, inbox: &Arc<Inbox>) -> bool {
        self.inbox
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, inbox))
    }

    /// Takes in what other threads gave back.
    fn take_in(&mut self) {
        let Some(inbox) = &self.inbox else { return };
        let returned = std::mem::take(&mut *lock(&inbox.returned)).buffers;
        for Returned {
            pool,
            max_cached,
            storage,
        } in returned
        {
            let slot = self.slot(pool);
            slot.taken -= 1;
            if !storage.is_empty() && slot.spare.free.len() < max_cached as usize {
                slot.spare.free.push(storage);
            }
        }
    }

    fn slot(&mut self, pool: u32) -> &mut Slot {
        let index = pool as usize;
        let slots = &mut self.current().slots;
        if index >= slots.len() {
            slots.resize_with(index + 1, || Slot {
                spare: Spare::new(),
                taken: 0,
            });
        }
        &mut slots[index]
    }
}

thread_local! {
    static CACHE: RefCell<Cache> = const { RefCell::new(Cache { vecs: Spare::new(), slots: Vec::new(), trimmed: 0, inbox: None }) };
}

/// Bumped by [`trim_all`]; each thread compares it with what it saw last.
static TRIM_ALL: AtomicUsize = AtomicUsize::new(0);

/// Bytes, and number of buffers, a thread keeps for [`take_vec`]: room for a batch of TLS
/// records and a few single ones.
const VEC_BYTES: usize = 512 * 1024;
const VEC_COUNT: usize = 8;

/// An empty vector with room for at least `capacity` bytes, reusing one a connection let go.
///
/// For framing buffers a connection holds while data moves and returns with [`recycle_vec`]
/// when it waits: idle connections then hold none, without an allocation per frame.
pub fn take_vec(capacity: usize) -> Vec<u8> {
    let mut vec = take_initialized(capacity);
    vec.clear();
    vec
}

/// [`take_vec`], but a reused vector keeps the bytes it held when recycled: a caller that
/// resizes it before use then initializes only what lies beyond them.
pub fn take_initialized(capacity: usize) -> Vec<u8> {
    let cached = CACHE.try_with(|cache| {
        let mut cache = cache.borrow_mut();
        let vecs = &mut cache.current().vecs;
        let best = vecs
            .free
            .iter()
            .enumerate()
            .filter(|(_, v)| v.capacity() >= capacity)
            .min_by_key(|(_, v)| v.capacity());
        best.map(|(index, _)| index).map(|index| vecs.take(index))
    });
    cached
        .ok()
        .flatten()
        .unwrap_or_else(|| Vec::with_capacity(capacity))
}

/// Returns a vector from [`take_vec`] to this thread's cache, or hands it back when the cache
/// does not keep it, for a caller that wipes what it frees. Cached contents are not cleared.
pub fn recycle_vec(vec: Vec<u8>) -> Option<Vec<u8>> {
    if vec.capacity() == 0 {
        return None;
    }
    let mut vec = Some(vec);
    let _ = CACHE.try_with(|cache| {
        let mut cache = cache.borrow_mut();
        let vecs = &mut cache.current().vecs;
        let kept: usize = vecs.free.iter().map(Vec::capacity).sum();
        if let Some(vec) =
            vec.take_if(|vec| vecs.free.len() < VEC_COUNT && kept + vec.capacity() <= VEC_BYTES)
        {
            vecs.free.push(vec);
        }
    });
    vec
}

/// The pool for copying byte streams; a TLS record fits in one buffer.
pub fn stream_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(16 * 1024, 0, 32))
}

/// For protocols whose plaintext frames exceed a TLS record. Idle relays return it too.
pub fn large_stream_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(64 * 1024, 0, 16))
}

/// For copies that batch many TLS records into one syscall.
pub fn huge_stream_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(256 * 1024, 0, 8))
}

/// For copies whose reads keep a cut-off frame of up to 64 KiB in front of a whole huge read.
pub fn jumbo_stream_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(320 * 1024, 0, 8))
}

/// How a stream that seals records where they lie, as TLS does, wants them laid out in a buffer
/// handed to it: `head` bytes of room before each record's plaintext of at most `max` bytes,
/// `tail` bytes after it, and at most `count` records in one buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRoom {
    pub head: usize,
    pub max: usize,
    pub tail: usize,
    pub count: usize,
}

/// Frees what this thread's caches kept and nobody took since the last call.
///
/// Caches fill to what the busiest moment needed and would hold that for good; called every so
/// often on each thread that moves data, this hands back what a quieter load no longer uses.
pub fn trim_thread() {
    let _ = CACHE.try_with(|cache| {
        let mut cache = cache.borrow_mut();
        let cache = cache.current();
        cache.take_in();
        cache.vecs.trim();
        cache.slots.iter_mut().for_each(|slot| slot.spare.trim());
    });
}

/// Has every thread free all the buffers its caches keep, at its next take, return or
/// [`trim_thread`]: for whoever decides from outside the shards that memory is short.
pub fn trim_all() {
    TRIM_ALL.fetch_add(1, Ordering::Relaxed);
}

/// 16 MiB of 256 KiB buffers a thread.
const CROWDED: usize = 64;

/// Buffers of one size. Each thread keeps at most `max_cached` free ones; others are freed on
/// return.
pub struct BufPool {
    id: u32,
    capacity: usize,
    headroom: usize,
    max_cached: u32,
}

impl BufPool {
    pub fn new(capacity: usize, headroom: usize, max_cached: usize) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        assert!(headroom <= capacity, "headroom larger than the buffer");
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        BufPool {
            id,
            capacity,
            headroom,
            max_cached: max_cached.try_into().unwrap_or(u32::MAX),
        }
    }

    /// The size of its buffers.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn get(&self) -> Buf {
        let cached = CACHE.try_with(|cache| {
            let mut cache = cache.borrow_mut();
            let owner = Arc::clone(cache.inbox());
            let slot = cache.slot(self.id);
            slot.taken += 1;
            let mut storage = slot.spare.pop();
            if storage.is_none() {
                cache.take_in();
                storage = cache.slot(self.id).spare.pop();
            }
            (storage, owner)
        });
        let (storage, owner) = match cached {
            Ok((storage, owner)) => (storage, Some(owner)),
            Err(_) => (None, None),
        };
        let storage = storage.unwrap_or_else(|| vec![0; self.capacity].into_boxed_slice());
        let home = Home {
            pool: self.id,
            max_cached: self.max_cached,
            owner,
        };
        Buf {
            storage,
            start: self.headroom,
            end: self.headroom,
            pool: Some(home),
        }
    }

    /// Free buffers this thread keeps.
    pub fn cached(&self) -> usize {
        self.with_slot(|slot| slot.spare.free.len()).unwrap_or(0)
    }

    /// Buffers this thread took and has not returned, about: a buffer dropped on
    /// another thread counts as returned once this one took it in.
    pub fn in_use(&self) -> usize {
        self.with_slot(|slot| usize::try_from(slot.taken).unwrap_or(0))
            .unwrap_or(0)
    }

    /// Whether this thread holds so many of the pool's buffers that whoever can do with a smaller
    /// one should: a buffer stays taken while its peer is slow to read, so with many such peers
    /// each holds one, where a few serve any number of peers that keep up.
    pub fn is_crowded(&self) -> bool {
        self.in_use() >= CROWDED
    }

    /// Frees the buffers of this pool this thread kept and no [`BufPool::get`] needed since the
    /// last call.
    pub fn trim(&self) {
        self.with_slot(|slot| slot.spare.trim());
    }

    fn with_slot<T>(&self, f: impl FnOnce(&mut Slot) -> T) -> Option<T> {
        CACHE
            .try_with(|cache| f(cache.borrow_mut().slot(self.id)))
            .ok()
    }
}

/// The pool a [`Buf`] returns to, and the thread that took it.
struct Home {
    pool: u32,
    max_cached: u32,
    owner: Option<Arc<Inbox>>,
}

impl Home {
    fn give_back(self, storage: Box<[u8]>) {
        let Home {
            pool,
            max_cached,
            owner,
        } = self;
        let mut storage = Some(storage);
        // A thread being torn down keeps nothing: the buffer is freed here.
        let _ = CACHE.try_with(|cache| {
            let mut cache = cache.borrow_mut();
            if owner.as_ref().is_some_and(|owner| !cache.owns(owner)) {
                return;
            }
            let slot = cache.slot(pool);
            slot.taken -= 1;
            if slot.spare.free.len() < max_cached as usize {
                slot.spare.free.extend(storage.take());
            }
        });
        if let (Some(owner), Some(storage)) = (owner, storage) {
            owner.put(Returned {
                pool,
                max_cached,
                storage,
            });
        }
    }
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, MutexGuard};

    /// [`trim_all`] empties the caches of every thread: tests that count cached buffers do not
    /// run alongside it.
    fn counting() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        lock(&LOCK)
    }

    #[test]
    fn headers_go_in_front_without_moving_the_payload() {
        let mut buf = Buf::new(32, 8);
        buf.extend_from_slice(b"payload").unwrap();
        buf.prepend(b"hd").unwrap();
        assert_eq!(&*buf, b"hdpayload");
        assert_eq!(buf.headroom(), 6);
        buf.advance(2);
        assert_eq!(&*buf, b"payload");
        assert_eq!(buf.prepend(&[0; 9]), Err(NoRoom));
        assert_eq!(buf.extend_from_slice(&[0; 32]), Err(NoRoom));
    }

    #[test]
    fn reads_land_in_the_spare_space() {
        let mut buf = Buf::new(16, 4);
        let spare = buf.spare_mut();
        spare[..3].copy_from_slice(b"abc");
        buf.commit(3);
        assert_eq!(&*buf, b"abc");
        assert_eq!(buf.tailroom(), 9);
        buf.truncate(1);
        assert_eq!(&*buf, b"a");
        buf.reset(2);
        assert!(buf.is_empty());
        assert_eq!(buf.headroom(), 2);
    }

    #[test]
    fn dropped_buffers_return_to_the_pool() {
        let _counting = counting();
        let pool = BufPool::new(64, 16, 2);
        let mut first = pool.get();
        first.extend_from_slice(b"x").unwrap();
        let second = pool.get();
        let third = pool.get();
        drop((first, second, third));
        assert_eq!(pool.cached(), 2);
        let reused = pool.get();
        assert!(reused.is_empty());
        assert_eq!(reused.headroom(), 16);
        assert_eq!((pool.cached(), pool.in_use()), (1, 1));
    }

    #[test]
    fn a_pool_is_crowded_while_many_of_its_buffers_are_taken() {
        let _counting = counting();
        let pool = BufPool::new(64, 0, 8);
        let mut held: Vec<Buf> = (1..CROWDED).map(|_| pool.get()).collect();
        assert!(!pool.is_crowded());
        held.push(pool.get());
        assert!(pool.is_crowded());
        held.pop();
        assert!(!pool.is_crowded());
    }

    #[test]
    fn trimming_frees_what_was_not_taken_since_the_last_trim() {
        let _counting = counting();
        let pool = BufPool::new(64, 0, 8);
        drop([pool.get(), pool.get(), pool.get()]);
        pool.trim();
        assert_eq!(pool.cached(), 3, "the first trim only starts counting");
        let taken = pool.get();
        pool.trim();
        assert_eq!(pool.cached(), 0, "the two left were not needed");
        drop(taken);
        pool.trim();
        assert_eq!(pool.cached(), 1, "the one returned since was in use");
        pool.trim();
        assert_eq!(pool.cached(), 0);
    }

    #[test]
    fn each_thread_keeps_its_own_buffers() {
        let _counting = counting();
        let pool = Arc::new(BufPool::new(64, 0, 4));
        #[expect(
            clippy::needless_collect,
            reason = "all threads must start before the first join"
        )]
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || {
                    let first = pool.get().storage.as_ptr();
                    for _ in 0..10_000 {
                        assert_eq!(
                            pool.get().storage.as_ptr(),
                            first,
                            "the same buffer comes back"
                        );
                    }
                    assert_eq!((pool.cached(), pool.in_use()), (1, 0));
                })
            })
            .collect();
        threads
            .into_iter()
            .for_each(|thread| thread.join().unwrap());
        assert_eq!(pool.cached(), 0, "nothing reached this thread");
    }

    #[test]
    fn a_buffer_dropped_elsewhere_goes_back_to_the_thread_that_took_it() {
        let _counting = counting();
        let pool = Arc::new(BufPool::new(64, 0, 4));
        let buf = pool.get();
        let taken = buf.storage.as_ptr();
        let other = Arc::clone(&pool);
        std::thread::spawn(move || {
            drop(buf);
            assert_eq!(
                (other.cached(), other.in_use()),
                (0, 0),
                "nothing kept on the dropping thread"
            );
        })
        .join()
        .unwrap();
        assert_eq!(pool.in_use(), 1, "not taken in yet");
        let again = pool.get();
        assert_eq!(again.storage.as_ptr(), taken, "the same buffer reused");
        assert_eq!(pool.in_use(), 1);
        drop(again);
        assert_eq!((pool.cached(), pool.in_use()), (1, 0));
    }

    /// Whatever became of a buffer another thread gave back, its taker holds it no longer: a
    /// count left behind would keep the pool crowded for good.
    #[test]
    fn buffers_freed_on_the_way_back_are_not_in_use() {
        let _counting = counting();
        let size = 64 * 1024;
        let pool = BufPool::new(size, 0, 4);
        let give_back = |count: usize| {
            let held: Vec<Buf> = (0..count).map(|_| pool.get()).collect();
            std::thread::spawn(move || drop(held)).join().unwrap();
            assert_eq!(pool.in_use(), count, "not taken in yet");
        };
        let fits = INBOX_BYTES / size;
        give_back(fits + CROWDED);
        CACHE.with_borrow(|cache| {
            let queue = lock(&cache.inbox.as_ref().unwrap().returned);
            assert_eq!(queue.bytes, fits * size, "the inbox is bounded");
        });
        trim_thread();
        assert_eq!((pool.in_use(), pool.is_crowded()), (0, false));

        give_back(3);
        trim_all();
        assert_eq!((pool.cached(), pool.in_use()), (0, 0));
    }

    #[test]
    fn trimming_all_threads_frees_every_cache() {
        let _counting = counting();
        let pool = BufPool::new(64, 0, 4);
        drop([pool.get(), pool.get()]);
        assert!(recycle_vec(Vec::with_capacity(64)).is_none());
        trim_all();
        assert_eq!(pool.cached(), 0);
        assert_eq!(CACHE.with_borrow(|cache| cache.vecs.free.len()), 0);
    }

    #[test]
    fn a_thread_keeps_vectors_up_to_its_bound_and_trims_them() {
        let _counting = counting();
        std::thread::spawn(|| {
            assert!(recycle_vec(Vec::with_capacity(VEC_BYTES / 2)).is_none());
            assert!(recycle_vec(Vec::with_capacity(VEC_BYTES / 2)).is_none());
            assert!(
                recycle_vec(Vec::with_capacity(1)).is_some(),
                "over the bytes a thread keeps"
            );
            assert!(take_vec(VEC_BYTES / 2).capacity() >= VEC_BYTES / 2);
            trim_thread();
            trim_thread();
            assert_eq!(CACHE.with_borrow(|cache| cache.vecs.free.len()), 0);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn packets_take_the_smallest_buffer_that_fits() {
        let small = packet_buf(3);
        assert_eq!(
            (small.headroom(), small.capacity()),
            (PACKET_HEADROOM, PACKET_HEADROOM + SMALL_PACKET)
        );
        let large = packet_buf(SMALL_PACKET + 1);
        assert_eq!(large.capacity(), PACKET_HEADROOM + MAX_PACKET);
    }
}
