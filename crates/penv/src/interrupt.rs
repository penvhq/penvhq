//! What Ctrl-C does before it ends penv: a terminal mode is put back, and a
//! last word is said. The process still dies of the signal, as its shell expects.

use std::sync::atomic::{AtomicPtr, Ordering};

use crate::tty::Saved;

const SIGINT: i32 = 2;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const STDERR: i32 = 2;

unsafe extern "C" {
    fn signal(signal: i32, handler: usize) -> usize;
    fn raise(signal: i32) -> i32;
    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
}

struct Last {
    mode: Option<Saved>,
    text: String,
}

static LAST: AtomicPtr<Last> = AtomicPtr::new(std::ptr::null_mut());

/// Holds the signal for as long as it lives.
pub struct Guard(usize);

/// On Ctrl-C, put `mode` back and write `text` to stderr, then end.
pub fn hold(mode: Option<Saved>, text: String) -> Guard {
    LAST.store(
        Box::into_raw(Box::new(Last { mode, text })),
        Ordering::SeqCst,
    );
    let handler = end as extern "C" fn(i32) as usize;
    let before = unsafe { signal(SIGINT, handler) };
    if before == SIG_IGN {
        // A job started with the signal ignored keeps ignoring it.
        unsafe { signal(SIGINT, SIG_IGN) };
    }
    Guard(before)
}

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { signal(SIGINT, self.0) };
        // Never freed: the handler may be reading it on another thread.
        LAST.store(std::ptr::null_mut(), Ordering::SeqCst);
    }
}

/// Only what a signal handler may call: no allocation and no lock.
extern "C" fn end(_: i32) {
    if let Some(last) = unsafe { LAST.load(Ordering::SeqCst).as_ref() } {
        if let Some(mode) = &last.mode {
            mode.put_back();
        }
        unsafe { write(STDERR, last.text.as_ptr().cast(), last.text.len()) };
    }
    unsafe {
        signal(SIGINT, SIG_DFL);
        raise(SIGINT);
    }
}
