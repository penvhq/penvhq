use std::fs::File;
use std::os::fd::FromRawFd;
use std::sync::Mutex;

unsafe extern "C" {
    fn posix_openpt(flags: i32) -> i32;
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname(fd: i32) -> *const std::ffi::c_char;
}

const O_RDWR: i32 = 2;
#[cfg(any(target_os = "linux", target_os = "android"))]
const O_NOCTTY: i32 = 0o400;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const O_NOCTTY: i32 = 0x20000;

/// A pseudo-terminal: the master end this test types into and reads, and the
/// path of the end the child is given.
pub fn open_pty() -> (File, String) {
    // `ptsname` answers in one static buffer, so two tests opening a terminal
    // at once could both be handed the same other end.
    static OPENING: Mutex<()> = Mutex::new(());
    let _one_at_a_time = OPENING.lock().unwrap();
    unsafe {
        let master = posix_openpt(O_RDWR | O_NOCTTY);
        assert!(master >= 0, "posix_openpt");
        assert_eq!(grantpt(master), 0, "grantpt");
        assert_eq!(unlockpt(master), 0, "unlockpt");
        let name = std::ffi::CStr::from_ptr(ptsname(master))
            .to_string_lossy()
            .into_owned();
        (File::from_raw_fd(master), name)
    }
}
