//! A best-effort walk of the parent chain, the last rung of agent detection.
//! Every platform is allowed to answer with nothing.

use penv_agent::Ancestry;

/// How far up to look before giving up on recognising anything.
#[cfg(any(unix, test))]
const MAX_DEPTH: usize = 64;

pub struct Processes;

impl Ancestry for Processes {
    fn parent_names(&self) -> Vec<String> {
        chain().to_vec()
    }
}

/// The walk runs once per process: every command asks more than once, and on
/// macOS each walk spawns `ps`.
fn chain() -> &'static [String] {
    static CHAIN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CHAIN.get_or_init(parents)
}

/// The names above `start`, nearest first. `lookup` answers a pid with its
/// parent and name.
#[cfg(any(unix, test))]
fn walk(start: u32, mut lookup: impl FnMut(u32) -> Option<(u32, String)>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = vec![start];
    let Some((mut pid, _)) = lookup(start) else {
        return out;
    };
    while out.len() < MAX_DEPTH && pid != 0 && !seen.contains(&pid) {
        let Some((parent, name)) = lookup(pid) else {
            break;
        };
        out.push(name);
        seen.push(pid);
        // PID 1 is named too: in a container it can be the agent itself.
        if pid == 1 {
            break;
        }
        pid = parent;
    }
    out
}

#[cfg(any(unix, test))]
fn is_interpreter(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    matches!(base.as_str(), "node" | "bun" | "deno")
        || base
            .strip_prefix("python")
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// The stem of the script in an interpreter's argv: its first argument that is
/// not a flag. Folders never count, and inline code is no script.
#[cfg(any(unix, test))]
fn script_stem(args: &[&str]) -> Option<String> {
    let mut rest = args.iter().skip(1).peekable();
    // `bun run x` and `deno run x` name the script after the subcommand.
    let runner = args
        .first()
        .is_some_and(|a| a.ends_with("bun") || a.ends_with("deno"));
    if runner {
        rest.next_if(|a| **a == "run");
    }
    for arg in rest {
        if matches!(*arg, "-c" | "-e" | "-p" | "--eval" | "--print") {
            return None;
        }
        if arg.is_empty() || arg.starts_with('-') {
            continue;
        }
        let base = arg.rsplit('/').next().unwrap_or(arg);
        let stem = match base.rsplit_once('.') {
            Some((stem, "js" | "mjs" | "cjs" | "ts" | "py")) => stem,
            _ => base,
        };
        return Some(stem.to_string());
    }
    None
}

#[cfg(target_os = "linux")]
fn parents() -> Vec<String> {
    walk(std::process::id(), |pid| {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))?
            .trim()
            .parse()
            .ok()?;
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        let name = name.trim();
        let script = is_interpreter(name)
            .then(|| std::fs::read(format!("/proc/{pid}/cmdline")).ok())
            .flatten()
            .and_then(|raw| {
                let line = String::from_utf8_lossy(&raw);
                script_stem(&line.split('\0').collect::<Vec<&str>>())
            });
        Some((parent, script.unwrap_or_else(|| name.to_string())))
    })
}

/// One `ps` for the whole table, walked in memory; spawning one per level would
/// cost more than the walk is worth. A second reads arguments, only when an
/// interpreter is in the chain.
#[cfg(all(unix, not(target_os = "linux")))]
fn parents() -> Vec<String> {
    use std::collections::BTreeMap;

    // By path, so nothing earlier in PATH can answer for the process table.
    fn ps(columns: &str) -> String {
        std::process::Command::new("/bin/ps")
            .args(["-Awwo", columns])
            .output()
            .map(|listing| String::from_utf8_lossy(&listing.stdout).into_owned())
            .unwrap_or_default()
    }

    let table: BTreeMap<u32, (u32, String)> = ps("pid=,ppid=,comm=")
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let parent = fields.next()?.parse().ok()?;
            let name = fields.collect::<Vec<&str>>().join(" ");
            (!name.is_empty()).then_some((pid, (parent, name)))
        })
        .collect();

    let args = std::cell::OnceCell::new();
    walk(std::process::id(), |pid| {
        let (parent, name) = table.get(&pid)?;
        let script = is_interpreter(name)
            .then(|| args.get_or_init(|| ps("pid=,args=")))
            .and_then(|listing| {
                listing.lines().find_map(|line| {
                    let mut fields = line.split_whitespace();
                    (fields.next()?.parse() == Ok(pid)).then(|| fields.collect::<Vec<&str>>())
                })
            })
            .and_then(|argv| script_stem(&argv));
        Some((*parent, script.unwrap_or_else(|| name.clone())))
    })
}

/// Windows has no cheap parent walk that does not shell out; the environment
/// markers carry detection there.
#[cfg(not(unix))]
fn parents() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parent_chain_is_walked_once_per_process() {
        assert!(std::ptr::eq(chain(), chain()));
        assert_eq!(Processes.parent_names(), chain());
    }

    /// Each pid's parent is the one below it, down to PID 1.
    fn ladder(pid: u32) -> Option<(u32, String)> {
        Some((pid - 1, format!("p{pid}")))
    }

    #[test]
    fn the_walk_goes_deep_and_names_pid_1() {
        let names = walk(10, ladder);
        assert_eq!(names.len(), 9);
        assert_eq!(names.first().map(String::as_str), Some("p9"));
        assert_eq!(names.last().map(String::as_str), Some("p1"));
    }

    #[test]
    fn the_walk_stops_on_a_self_parent_or_a_loop() {
        assert_eq!(walk(5, |pid| Some((pid, "x".into()))), Vec::<String>::new());
        let table = |pid| Some((if pid == 7 { 6 } else { 7 }, format!("p{pid}")));
        assert_eq!(walk(5, table), ["p7", "p6"]);
    }

    #[test]
    fn the_walk_is_bounded() {
        assert_eq!(walk(1000, ladder).len(), 64);
    }

    #[test]
    fn an_interpreter_is_named_by_its_script() {
        for name in [
            "node",
            "bun",
            "deno",
            "python",
            "python3",
            "python3.12",
            "Python",
        ] {
            assert!(is_interpreter(name), "{name}");
        }
        for name in ["nodemon", "python-config", "bash", "gemini"] {
            assert!(!is_interpreter(name), "{name}");
        }
        let stem = |args: &[&str]| script_stem(args);
        assert_eq!(
            stem(&["node", "/usr/bin/gemini", ""]).as_deref(),
            Some("gemini")
        );
        assert_eq!(
            stem(&["node", "--no-warnings", "/x/amp.mjs", "cursor"]).as_deref(),
            Some("amp")
        );
        assert_eq!(
            stem(&["bun", "run", "/x/codex.ts"]).as_deref(),
            Some("codex")
        );
        assert_eq!(
            stem(&["node", "/x/@google/gemini-cli/dist/index.js"]).as_deref(),
            Some("index")
        );
        assert_eq!(stem(&["python3", "-c", "amp"]), None);
        assert_eq!(stem(&["node"]), None);
    }
}
