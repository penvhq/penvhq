//! Starts one checked file and hands over its output.

use std::fs::{self, DirBuilder};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use penv_providers::{Finished, MAX_BODY, Program};
use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

use super::find::Opened;
use super::tree::Tree;

/// Never the program's own folder: whoever can write there would get the token.
const PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const PAUSE: Duration = Duration::from_millis(5);
/// How long the rest of the output may take once the program ended.
const GRACE: Duration = Duration::from_millis(500);

pub fn run(
    file: &Opened,
    program: &Program,
    lang: Option<&str>,
    limit: Duration,
) -> io::Result<Finished> {
    let home = Home::new()?;
    let mut command = Command::new(target(file));
    command
        .arg0(file.path())
        .args(&program.args)
        .env_clear()
        .envs(program.env.iter().map(|(name, value)| (name, value)))
        .envs(lang.map(|lang| ("LANG", lang)))
        .env("PATH", PATH)
        .env("HOME", &home.0)
        .env("TMPDIR", &home.0)
        .current_dir(&home.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: both are single system calls, which a forked child may make.
    unsafe { command.pre_exec(alone) };

    let mut tree = Tree::new()?;
    file.unchanged()?;
    let mut child = command.spawn()?;
    let begun = Instant::now();
    let stdout = child.stdout.take().expect("stdout is piped");
    let (to, from) = mpsc::channel();
    // Left behind if a process penv could not end holds the output open.
    thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.take(MAX_BODY as u64 + 1).read_to_end(&mut out);
        let _ = to.send(read.map(|_| out));
    });

    let root = Pid::from_child(&child);
    let mut out = None;
    let ended = loop {
        out = out.or_else(|| from.try_recv().ok());
        let long = |out: &io::Result<Vec<u8>>| out.as_ref().is_ok_and(|out| out.len() > MAX_BODY);
        if out.as_ref().is_some_and(long) {
            break true;
        }
        if has_ended(root) {
            break true;
        }
        if begun.elapsed() >= limit {
            break false;
        }
        tree.look(root);
        thread::sleep(PAUSE);
    };
    if ended {
        out = out.or_else(|| from.recv_timeout(GRACE).ok());
    }
    // Before the wait, which gives the group's number back to the system.
    tree.end_group(root);
    let status = child.wait();
    tree.end_rest();
    let status = status?;

    let whole = out.and_then(Result::ok);
    Ok(Finished {
        code: status.code().filter(|_| ended),
        cut: ended && whole.as_ref().is_none_or(|out| out.len() > MAX_BODY),
        stdout: whole.unwrap_or_default(),
    })
}

/// On Linux the opened file, so what was hashed is what starts. On macOS its
/// path, which was compared with the opened file just before.
fn target(file: &Opened) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let open = file.by_descriptor();
        // Absent where /proc is not mounted.
        if open.exists() {
            return open;
        }
    }
    file.path().to_path_buf()
}

/// A session of its own: no terminal, and a group that can be ended as one.
fn alone() -> io::Result<()> {
    rustix::process::setsid()?;
    // penv may be killed before it can end the program.
    #[cfg(target_os = "linux")]
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    Ok(())
}

/// Whether the program ended. It stays a zombie, so its number stays its own.
fn has_ended(root: Pid) -> bool {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    // An error means there is no such child any more.
    !matches!(waitid(WaitId::Pid(root), options), Ok(None))
}

/// A new empty folder only this person can open, deleted after.
struct Home(PathBuf);

impl Home {
    fn new() -> io::Result<Home> {
        let random = || RandomState::new().build_hasher().finish();
        let name = format!("penv-{:016x}{:016x}", random(), random());
        let path = Path::new(&std::env::temp_dir()).join(name);
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Home(path))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
