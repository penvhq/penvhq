//! Every process a program leaves behind, so none outlives the read with the
//! token in it.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::process::{Pid, Signal, kill_process, kill_process_group};

/// Held while a program runs. On Linux an orphan becomes penv's own child, and
/// penv starts nothing else meanwhile, so what is new is the program's.
static ONE: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    pid: i32,
    parent: i32,
    /// With `pid`, one process for as long as the machine is up.
    begun: String,
    zombie: bool,
}

pub struct Tree {
    /// Linux: the children penv had before. macOS: the program's processes seen.
    known: Vec<Process>,
    #[cfg(target_os = "macos")]
    looked: Option<std::time::Instant>,
    _one: MutexGuard<'static, ()>,
}

/// The processes under `roots` in `table`, without the roots.
fn below(table: &[Process], roots: &[i32]) -> Vec<Process> {
    let mut found: Vec<Process> = Vec::new();
    let mut from = roots.to_vec();
    while let Some(parent) = from.pop() {
        for process in table.iter().filter(|p| p.parent == parent) {
            if !roots.contains(&process.pid) && !found.contains(process) {
                from.push(process.pid);
                found.push(process.clone());
            }
        }
    }
    found
}

fn kill(process: &Process) {
    if let Some(pid) = Pid::from_raw(process.pid) {
        let _ = kill_process(pid, Signal::KILL);
    }
}

impl Tree {
    pub fn end_group(&mut self, root: Pid) {
        self.last_look(root);
        let _ = kill_process_group(root, Signal::KILL);
    }
}

#[cfg(target_os = "linux")]
impl Tree {
    /// Before the program starts: from here orphans come back to penv.
    pub fn new() -> io::Result<Tree> {
        let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let me = rustix::process::getpid();
        let table = table();
        let mine = |p: &&Process| p.parent == me.as_raw_nonzero().get();
        let known = table.iter().filter(mine).cloned().collect();
        rustix::process::set_child_subreaper(Some(me))?;
        Ok(Tree { known, _one: one })
    }

    pub fn look(&mut self, _root: Pid) {}

    fn last_look(&mut self, _root: Pid) {}

    /// Ends what left the group, again until nothing is left: one that ends may
    /// have started another.
    pub fn end_rest(&mut self) {
        use rustix::process::{WaitOptions, waitpid};
        use std::time::{Duration, Instant};

        let me = rustix::process::getpid().as_raw_nonzero().get();
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_secs(2) {
            let mut table = table();
            table.retain(|p| {
                !self
                    .known
                    .iter()
                    .any(|k| (k.pid, &k.begun) == (p.pid, &p.begun))
            });
            let left = below(&table, &[me]);
            if left.is_empty() {
                return;
            }
            for process in &left {
                if !process.zombie {
                    kill(process);
                }
                if process.parent == me {
                    let _ = waitpid(Pid::from_raw(process.pid), WaitOptions::NOHANG);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = rustix::process::set_child_subreaper(None);
    }
}

#[cfg(target_os = "linux")]
fn table() -> Vec<Process> {
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    let pids = entries.filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok());
    pids.filter_map(|pid| stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?))
        .collect()
}

/// One line of `/proc/<pid>/stat`. The name in it may hold spaces and brackets.
#[cfg(any(target_os = "linux", test))]
fn stat(line: &str) -> Option<Process> {
    let pid = line.split_once(' ')?.0.parse().ok()?;
    let mut rest = line.rsplit_once(')')?.1.split_whitespace();
    let zombie = rest.next()? == "Z";
    let parent = rest.next()?.parse().ok()?;
    Some(Process {
        pid,
        parent,
        begun: rest.nth(17)?.to_string(),
        zombie,
    })
}

#[cfg(target_os = "macos")]
impl Tree {
    pub fn new() -> io::Result<Tree> {
        Ok(Tree {
            known: Vec::new(),
            looked: None,
            _one: ONE.lock().unwrap_or_else(PoisonError::into_inner),
        })
    }

    /// macOS gives an orphan to launchd, so penv remembers the children it saw.
    pub fn look(&mut self, root: Pid) {
        let every = std::time::Duration::from_millis(100);
        if self.looked.is_none_or(|at| at.elapsed() >= every) {
            self.last_look(root);
            self.looked = Some(std::time::Instant::now());
        }
    }

    fn last_look(&mut self, root: Pid) {
        let table = table();
        let mut roots = vec![root.as_raw_nonzero().get()];
        roots.extend(alive(&table, &self.known).iter().map(|p| p.pid));
        for process in below(&table, &roots) {
            let same = |k: &Process| (k.pid, &k.begun) == (process.pid, &process.begun);
            if !self.known.iter().any(same) {
                self.known.push(process);
            }
        }
    }

    pub fn end_rest(&mut self) {
        let table = table();
        let left = alive(&table, &self.known);
        let pids: Vec<_> = left.iter().map(|p| p.pid).collect();
        for process in left.iter().chain(&below(&table, &pids)) {
            kill(process);
        }
    }
}

/// Those of `known` still in `table`, and not others with their numbers.
#[cfg(any(target_os = "macos", test))]
fn alive(table: &[Process], known: &[Process]) -> Vec<Process> {
    let still = |p: &&Process| known.iter().any(|k| (k.pid, &k.begun) == (p.pid, &p.begun));
    table.iter().filter(still).cloned().collect()
}

#[cfg(target_os = "macos")]
fn table() -> Vec<Process> {
    let ps = std::process::Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,state=,lstart="])
        .env("LC_ALL", "C")
        .output();
    let ps = ps.map(|ps| ps.stdout).unwrap_or_default();
    let ps = String::from_utf8_lossy(&ps);
    ps.lines().filter_map(ps_line).collect()
}

#[cfg(any(target_os = "macos", test))]
fn ps_line(line: &str) -> Option<Process> {
    let mut words = line.split_whitespace();
    Some(Process {
        pid: words.next()?.parse().ok()?,
        parent: words.next()?.parse().ok()?,
        zombie: words.next()?.starts_with('Z'),
        begun: words.collect::<Vec<_>>().join(" "),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i32, parent: i32, begun: &str) -> Process {
        Process {
            pid,
            parent,
            begun: begun.into(),
            zombie: false,
        }
    }

    #[test]
    fn a_table_line_is_read_whatever_the_process_is_called() {
        let line = "42 (a) R 1 (b) S 7 42 42 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 98765 1 1";
        assert_eq!(stat(line), Some(process(42, 7, "98765")));
        let zombie = stat(&line.replace(" S 7", " Z 7")).unwrap();
        assert!(zombie.zombie);
        let line = "  42     7 Ss   Tue Dec 23 04:00:00 2026";
        assert_eq!(
            ps_line(line),
            Some(process(42, 7, "Tue Dec 23 04:00:00 2026"))
        );
        assert_eq!(ps_line("garbage"), None);
    }

    #[test]
    fn descendants_are_found_at_any_depth_and_a_reused_number_is_not() {
        let table = [
            process(2, 1, "a"),
            process(3, 2, "b"),
            process(4, 3, "c"),
            process(5, 1, "d"),
        ];
        let pids = |found: Vec<Process>| found.iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(pids(below(&table, &[2])), [3, 4]);
        assert_eq!(pids(below(&table, &[1])), [2, 5, 3, 4]);
        let known = [process(3, 2, "b"), process(5, 1, "earlier")];
        assert_eq!(pids(alive(&table, &known)), [3]);
    }
}
