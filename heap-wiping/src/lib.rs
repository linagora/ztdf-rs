//! An allocator that looks at what a thread frees.
//!
//! The ztdf crate keeps its keys in types that wipe themselves when they are
//! dropped. Whether a buffer was wiped before it went back to the allocator is a
//! fact about memory that was freed, and a program cannot read that without
//! `unsafe` code, which the ztdf workspace forbids. This crate is not a member of
//! the workspace, and is where that code is: an allocator that, for a thread that
//! asks it to, reads every block that the thread frees or moves for byte strings
//! that must not be there, before it gives the block back.
//!
//! [`looking_for`] runs a piece of work with the allocator looking, and says what
//! it saw. What it looks at is the heap. It does not see the stack, the
//! registers, or what a move of a value left behind, and it only sees the
//! blocks that a thread frees while it looks.
//!
//! The block is read as bytes, whether or not each one of them was ever written:
//! a program may not do that, as a rule, and an allocator is where it is the
//! point. It is why this crate is a tool for tests, and is linked into nothing
//! else.

#![deny(unsafe_op_in_unsafe_fn)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// The longest byte string that is looked for.
pub const MAX_LEN: usize = 64;

/// The shortest byte string that is looked for. A block is taken to hold a
/// string when it holds one of three pieces of it, of this length, at the start,
/// in the middle and at the end: so that a string that was wiped in part is
/// found as well.
pub const MIN_LEN: usize = 12;

/// How many byte strings are looked for at once.
pub const MAX_NEEDLES: usize = 16;

/// How many finds are kept.
const MAX_FINDS: usize = 32;

/// How a block was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// It was freed.
    Freed,
    /// It was grown or shrunk, and may have been left where it was, whole, in
    /// memory that is free now.
    Moved,
}

/// A byte string that was in a block, at the moment that the block was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Find {
    /// The position, from 0, of the string among those that were looked for.
    pub needle: usize,
    /// Whether it was its bytes in the reverse order that were found, which is
    /// how an integer that is made of limbs is in memory.
    pub reversed: bool,
    /// The length of the block, in bytes.
    pub block: usize,
    /// How the block was given up.
    pub how: How,
}

impl Find {
    const NONE: Self = Self {
        needle: 0,
        reversed: false,
        block: 0,
        how: How::Freed,
    };
}

/// What a run of work left in the blocks that it freed or moved.
#[derive(Debug)]
pub struct Looked<T> {
    /// What the work returned.
    pub value: T,
    /// The strings that were found, and in how big a block: the first of the
    /// finds, if there are many.
    pub finds: Vec<Find>,
    /// How many finds there were in all: one for each string in each block.
    pub total: usize,
    /// How many blocks the allocator did not read, because it could not take
    /// its lock. It is not expected to be anything but 0.
    pub unchecked: usize,
}

#[derive(Clone, Copy)]
struct Needle {
    len: usize,
    bytes: [u8; MAX_LEN],
}

impl Needle {
    const NONE: Self = Self {
        len: 0,
        bytes: [0; MAX_LEN],
    };

    fn new(bytes: &[u8], reversed: bool) -> Self {
        let mut needle = Self::NONE;
        needle.len = bytes.len();
        needle.bytes[..bytes.len()].copy_from_slice(bytes);
        if reversed {
            needle.bytes[..bytes.len()].reverse();
        }
        needle
    }
}

/// What the allocator is looking for, and what it found: in static memory, so
/// that the allocator never allocates.
struct State {
    /// Each string, as it is and then reversed.
    needles: [Needle; 2 * MAX_NEEDLES],
    count: usize,
    finds: [Find; MAX_FINDS],
    total: usize,
}

impl State {
    const NONE: Self = Self {
        needles: [Needle::NONE; 2 * MAX_NEEDLES],
        count: 0,
        finds: [Find::NONE; MAX_FINDS],
        total: 0,
    };
}

static STATE: Mutex<State> = Mutex::new(State::NONE);

/// The number of blocks that were not read for want of the lock.
static UNCHECKED: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Whether the allocator looks at the blocks that this thread frees. No
    /// destructor and no lazy initialisation: the allocator may read it at any
    /// time in the life of a thread, and must not allocate to do it.
    static LOOKING: Cell<bool> = const { Cell::new(false) };
}

/// Stops looking when it is dropped, which a panic of the work does too.
struct Stop;

impl Drop for Stop {
    fn drop(&mut self) {
        LOOKING.set(false);
    }
}

/// Runs `work` on this thread with the allocator looking, in every block that
/// the thread frees or moves meanwhile, for each of `needles`, as they are and
/// with their bytes in the reverse order. What `work` makes must be dropped
/// inside it, to be looked at: what it returns is not.
///
/// # Panics
///
/// If a string is shorter than [`MIN_LEN`] or longer than [`MAX_LEN`], if there
/// are more than [`MAX_NEEDLES`], or if the thread is looking already.
pub fn looking_for<T>(needles: &[&[u8]], work: impl FnOnce() -> T) -> Looked<T> {
    assert!(
        needles.len() <= MAX_NEEDLES,
        "{} strings, and no more than {MAX_NEEDLES} are looked for",
        needles.len()
    );
    for needle in needles {
        assert!(
            (MIN_LEN..=MAX_LEN).contains(&needle.len()),
            "a string of {} bytes: only those of {MIN_LEN} to {MAX_LEN} are looked for",
            needle.len()
        );
    }
    assert!(!LOOKING.get(), "the thread is looking already");
    {
        // Nothing in here can panic: the lock is never held across a panic.
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        *state = State::NONE;
        for (position, needle) in needles.iter().enumerate() {
            state.needles[2 * position] = Needle::new(needle, false);
            state.needles[2 * position + 1] = Needle::new(needle, true);
        }
        state.count = needles.len();
    }
    UNCHECKED.store(0, Ordering::Relaxed);

    LOOKING.set(true);
    let stop = Stop;
    let value = work();
    drop(stop);

    let state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    Looked {
        value,
        finds: state.finds[..state.total.min(MAX_FINDS)].to_vec(),
        total: state.total,
        unchecked: UNCHECKED.load(Ordering::Relaxed),
    }
}

/// The byte at `at` of the block.
#[allow(unsafe_code)]
fn byte(block: *const u8, at: usize) -> u8 {
    // SAFETY: the callers keep `at` below the length of a block that the
    // program's allocator has handed out and not yet taken back.
    unsafe { block.add(at).read_volatile() }
}

/// Whether the block holds `piece`.
fn holds(block: *const u8, len: usize, piece: &[u8]) -> bool {
    let mut at = 0;
    while at + piece.len() <= len {
        if byte(block, at) == piece[0]
            && piece[1..]
                .iter()
                .enumerate()
                .all(|(offset, wanted)| byte(block, at + 1 + offset) == *wanted)
        {
            return true;
        }
        at += 1;
    }
    false
}

/// Whether the block holds the start, the middle or the end of `needle`.
fn holds_a_piece(block: *const u8, len: usize, needle: &Needle) -> bool {
    let bytes = &needle.bytes[..needle.len];
    let last = needle.len - MIN_LEN;
    [0, last / 2, last]
        .into_iter()
        .any(|start| holds(block, len, &bytes[start..start + MIN_LEN]))
}

/// What the allocator does for a block that is given up, if this thread is
/// looking: reads it for each of the strings, and notes what it finds. It does
/// not allocate, and does not wait.
fn look(block: *mut u8, len: usize, how: How) {
    if len < MIN_LEN || !LOOKING.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    let Ok(mut state) = STATE.try_lock() else {
        UNCHECKED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    for index in 0..2 * state.count {
        if holds_a_piece(block, len, &state.needles[index]) {
            let at = state.total;
            if at < MAX_FINDS {
                state.finds[at] = Find {
                    needle: index / 2,
                    reversed: index % 2 == 1,
                    block: len,
                    how,
                };
            }
            state.total += 1;
        }
    }
}

/// The system's allocator, with a look at each block that a thread that is
/// looking gives up. Make it the global allocator of the program:
///
/// ```ignore
/// #[global_allocator]
/// static ALLOCATOR: ztdf_heap_wiping::Watching = ztdf_heap_wiping::Watching;
/// ```
pub struct Watching;

#[allow(unsafe_code)]
// SAFETY: each method gives what the system's allocator gives, for the same
// arguments, and does nothing to the memory of a block before it passes it on
// but read it.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        look(ptr, layout.size(), How::Freed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        look(ptr, layout.size(), How::Moved);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}
