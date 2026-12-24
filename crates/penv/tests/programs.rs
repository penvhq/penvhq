//! The programs a provider's `Run` starts, with a real program built for it.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use penv::error::Exit;
use penv::programs::{Found, Runner, Status, approve, describe, find, forget, repository, status};
use penv_cloud::{Address, Fetched, Keychain, MemoryKeychain, NoKeychain};
use penv_providers::{
    Ask, Finished, Folder, Host, Interpreter, Kind, MAX_BODY, NotStarted, Program, Programs,
    Request, Response, Spec, Transport, Unreachable, Words,
};

/// While a program runs, a new child of this process counts as the program's.
static ONE: Mutex<()> = Mutex::new(());

/// A machine with one built `op` in `bin`, and nothing allowed.
struct Machine {
    root: PathBuf,
    store: Rc<MemoryKeychain>,
    marks: Cell<u32>,
    _one: MutexGuard<'static, ()>,
}

fn built() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("program");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/program.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let mut rustc = Command::new(rustc);
        rustc
            .args(["--edition", "2024", "-o"])
            .arg(&out)
            .arg(source);
        assert!(rustc.status().unwrap().success());
        out
    })
}

impl Machine {
    fn new(name: &str) -> Machine {
        let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("programs-{name}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("repo/.git")).unwrap();
        let root = root.canonicalize().unwrap();
        fs::copy(built(), root.join("bin/op")).unwrap();
        Machine {
            root,
            store: Rc::default(),
            marks: Cell::new(0),
            _one: one,
        }
    }

    fn op(&self) -> PathBuf {
        self.root.join("bin/op")
    }

    fn find(&self, folders: &[&str]) -> Result<Found, penv::error::CliError> {
        let folders = folders.iter().map(|folder| match *folder {
            "." | "" => PathBuf::from(folder),
            _ => self.root.join(folder),
        });
        let path: OsString = std::env::join_paths(folders).unwrap();
        find("1Password", "op", &path, &self.root.join("repo"))
    }

    fn allowed(name: &str) -> Machine {
        let machine = Machine::new(name);
        let found = machine.find(&["bin"]).unwrap();
        approve(&*machine.store, "onepassword-cli", &found, None).unwrap();
        machine
    }

    fn runner(&self) -> Runner {
        Runner::new(self.store.clone(), Some("C.UTF-8".into()))
    }

    fn run(&self, args: &[&str]) -> Result<Finished, Words> {
        self.run_within(args, Duration::from_secs(20))
    }

    fn run_within(&self, args: &[&str], limit: Duration) -> Result<Finished, Words> {
        let mut runner = self.runner();
        runner.limit = limit;
        let ran = runner.run(&Program {
            provider: "onepassword-cli".into(),
            name: "op".into(),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env: vec![("OP_SERVICE_ACCOUNT_TOKEN".into(), "tokenFAKE".into())],
        });
        ran.map_err(|NotStarted(words)| words)
    }

    /// A path a detached process writes its number to.
    fn mark(&self) -> PathBuf {
        self.marks.set(self.marks.get() + 1);
        self.root.join(format!("pid-{}", self.marks.get()))
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Whether the process named in `mark` is gone, given a moment.
fn is_gone(mark: &Path) -> bool {
    let pid = fs::read_to_string(mark).expect("the detached process started");
    let begun = Instant::now();
    while begun.elapsed() < Duration::from_secs(2) {
        let mut ps = Command::new("ps");
        ps.args(["-o", "state=", "-p", &pid]);
        let state = ps.output().unwrap().stdout;
        let state = String::from_utf8_lossy(&state).trim().to_string();
        if state.is_empty() || state.starts_with('Z') {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn executable(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn an_allowed_program_is_started_and_a_changed_one_is_not() {
    let machine = Machine::allowed("changed");
    let ran = machine.run(&["item"]).unwrap();
    assert_eq!((ran.code, ran.cut), (Some(0), false));
    assert!(ran.stdout.starts_with(b"{\"fields\""));

    // As much as one byte after the end, which no loader reads.
    let mut bytes = fs::read(machine.op()).unwrap();
    bytes.push(0);
    fs::write(machine.op(), bytes).unwrap();
    let words = machine.run(&["item"]).unwrap_err();
    assert_eq!(words.code, "program_changed");
    assert!(words.fix.contains("penv provider add onepassword-cli"));
    let state = status(&*machine.store, "onepassword-cli", "op").unwrap();
    assert!(matches!(state, Status::Changed(_)));

    fs::remove_file(machine.op()).unwrap();
    assert_eq!(machine.run(&["item"]).unwrap_err().code, "program_changed");
}

#[test]
fn a_program_no_one_allowed_is_not_started() {
    let machine = Machine::new("not-allowed");
    let words = machine.run(&["item"]).unwrap_err();
    assert_eq!(words.code, "program_not_allowed");
    let state = || status(&*machine.store, "onepassword-cli", "op").unwrap();
    assert_eq!(state(), Status::NotAllowed);

    let found = machine.find(&["bin"]).unwrap();
    let approval = approve(&*machine.store, "onepassword-cli", &found, None).unwrap();
    assert_eq!(state(), Status::Allowed(approval));
    // What is allowed is a program for one provider, not either alone.
    assert_eq!(
        status(&*machine.store, "onepassword-cli", "bws").unwrap(),
        Status::NotAllowed
    );
    assert_eq!(
        status(&*machine.store, "bitwarden", "op").unwrap(),
        Status::NotAllowed
    );
    assert!(forget(&*machine.store, "onepassword-cli").unwrap());
    assert!(!forget(&*machine.store, "onepassword-cli").unwrap());
    assert_eq!(state(), Status::NotAllowed);
}

#[test]
fn a_pinned_hash_must_be_the_one_found_and_an_approval_needs_a_keychain() {
    let machine = Machine::new("pinned");
    let found = machine.find(&["bin"]).unwrap();
    let hash = penv_cloud::sha256_hex(&fs::read(machine.op()).unwrap());
    assert_eq!(found.sha256, hash);
    let approve = |store: &dyn Keychain, pinned: Option<String>| {
        approve(store, "p", &found, pinned.as_deref())
    };
    let error = approve(&*machine.store, Some("0".repeat(64))).unwrap_err();
    assert_eq!(
        (error.code, error.exit),
        ("program_changed", Exit::Validation)
    );
    assert!(machine.store.items().is_empty());
    approve(&*machine.store, Some(hash.to_uppercase())).unwrap();
    let error = approve(&NoKeychain, None).unwrap_err();
    assert_eq!(error.code, "no_keychain");
}

#[test]
fn only_a_native_program_of_the_right_name_is_found() {
    let machine = Machine::new("native");
    let code = |folders: &[&str]| machine.find(folders).unwrap_err().code;
    for folder in ["script", "bare", "link", "shim", "plain"] {
        fs::create_dir(machine.root.join(folder)).unwrap();
    }
    executable(&machine.root.join("script/op"), "#!/bin/sh\necho hi\n");
    executable(&machine.root.join("bare/op"), "echo hi\n");
    // A native program that starts another by the name it was called with.
    fs::copy(built(), machine.root.join("shim/mise")).unwrap();
    symlink(machine.root.join("shim/mise"), machine.root.join("shim/op")).unwrap();
    symlink(machine.op(), machine.root.join("link/op")).unwrap();
    fs::write(machine.root.join("plain/op"), "not a program").unwrap();

    // The first match is refused, and the good one after it is not tried.
    assert_eq!(code(&["script", "bin"]), "program_not_native");
    assert_eq!(code(&["bare", "bin"]), "program_not_native");
    assert_eq!(code(&["shim", "bin"]), "program_other_name");
    assert_eq!(code(&["shim/none"]), "program_not_found");

    let found = machine.find(&["plain", "link"]).unwrap();
    assert_eq!(found.at, machine.root.join("link/op"));
    assert_eq!(found.path, machine.op());
}

#[test]
fn a_program_in_the_repository_or_a_relative_folder_is_not_found() {
    let machine = Machine::new("repository");
    let bin = machine.root.join("repo/node_modules/.bin");
    fs::create_dir_all(&bin).unwrap();
    fs::copy(built(), bin.join("op")).unwrap();
    fs::create_dir(machine.root.join("out")).unwrap();
    symlink(bin.join("op"), machine.root.join("out/op")).unwrap();
    symlink(&bin, machine.root.join("way-in")).unwrap();

    let found = machine
        .find(&["", ".", "repo/node_modules/.bin", "way-in", "bin"])
        .unwrap();
    assert_eq!(found.path, machine.op());
    let inside = machine.find(&["repo/node_modules/.bin"]).unwrap_err();
    assert_eq!(inside.code, "program_not_found");
    let out = machine.find(&["out", "bin"]).unwrap_err();
    assert_eq!(out.code, "program_in_repository");
    assert_eq!(repository(&bin), machine.root.join("repo"));
}

#[test]
fn a_program_gets_no_variable_but_its_own_and_an_empty_folder() {
    let machine = Machine::allowed("environment");
    assert!(std::env::vars().count() > 6, "nothing to leak");
    let ran = machine.run(&["env"]).unwrap();
    let text = String::from_utf8(ran.stdout).unwrap();
    let lines: Vec<(&str, &str)> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let value = |name: &str| lines.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);

    let mut names: Vec<_> = lines[6..].iter().map(|(name, _)| *name).collect();
    names.retain(|name| *name != "__CF_USER_TEXT_ENCODING");
    names.sort_unstable();
    let wanted = ["HOME", "LANG", "OP_SERVICE_ACCOUNT_TOKEN", "PATH", "TMPDIR"];
    assert_eq!(names, wanted);
    assert_eq!(value("PATH"), Some("/usr/bin:/bin:/usr/sbin:/sbin"));
    assert_eq!(value("stdin"), Some("\"\""));
    assert_eq!(value("tty"), Some("false"));
    assert_eq!(value("files"), Some("0"));
    let op = machine.op().display().to_string();
    assert_eq!(value("arg0"), Some(op.as_str()));
    assert_eq!(value("exe"), Some(op.as_str()));
    let home = value("HOME").unwrap();
    assert_eq!(value("TMPDIR"), Some(home));
    assert!(value("cwd").unwrap().ends_with(home));
    assert!(!Path::new(home).exists(), "the folder is deleted after");
}

#[test]
fn an_exit_code_comes_back_and_stderr_does_not() {
    let machine = Machine::allowed("exit");
    let ran = machine.run(&["fail", "7"]).unwrap();
    assert_eq!((ran.code, ran.cut), (Some(7), false));
    assert!(ran.stdout.is_empty());
}

#[test]
fn a_program_that_takes_too_long_ends_with_what_it_started() {
    let machine = Machine::allowed("timeout");
    let begun = Instant::now();
    let limit = Duration::from_secs(2);
    let ran = machine.run_within(&["sleep"], limit).unwrap();
    assert_eq!((ran.code, ran.cut), (None, false));
    let mark = machine.mark();
    let args = ["orphan-and-sleep", mark.to_str().unwrap()];
    let ran = machine.run_within(&args, limit).unwrap();
    assert_eq!(ran.code, None);
    assert!(begun.elapsed() < Duration::from_secs(15));
    // On macOS one that detaches faster than penv looks can live on.
    if cfg!(target_os = "linux") {
        assert!(is_gone(&mark));
    }
}

#[test]
fn what_a_program_leaves_behind_is_ended_after_a_clean_exit() {
    let machine = Machine::allowed("orphan");
    let mut bystander = Command::new("sleep").arg("60").spawn().unwrap();
    let mark = machine.mark();
    let ran = machine.run(&["orphan", mark.to_str().unwrap()]).unwrap();
    assert_eq!((ran.code, ran.cut), (Some(0), false));
    assert_eq!(ran.stdout, b"{}");
    if cfg!(target_os = "linux") {
        assert!(is_gone(&mark));
    }
    assert!(bystander.try_wait().unwrap().is_none(), "penv's own child");
    bystander.kill().unwrap();
    bystander.wait().unwrap();
}

#[test]
fn output_that_is_too_long_or_held_open_is_marked_cut() {
    let machine = Machine::allowed("output");
    let most = MAX_BODY.to_string();
    let ran = machine.run(&["long", &most]).unwrap();
    assert_eq!((ran.stdout.len(), ran.cut), (MAX_BODY, false));

    let begun = Instant::now();
    let ran = machine.run(&["flood"]).unwrap();
    assert!(ran.cut);
    assert_eq!(ran.stdout.len(), MAX_BODY + 1);

    let mark = machine.mark();
    let ran = machine.run(&["hold", mark.to_str().unwrap()]).unwrap();
    assert!(ran.cut);
    assert!(is_gone(&mark));
    assert!(begun.elapsed() < Duration::from_secs(15));
}

struct Silent;

impl Transport for Silent {
    fn send(&self, _: &Request) -> Result<Response, Unreachable> {
        panic!("a provider with Run sends no request")
    }
}

#[test]
fn a_built_in_provider_reads_through_its_allowed_program() {
    let machine = Machine::allowed("read");
    let folder = Folder::built_in("onepassword-cli").unwrap();
    let toml = folder.file("provider.toml").unwrap();
    let spec = Spec::parse("onepassword-cli", toml).unwrap();
    let starts = spec.starts().unwrap();
    assert_eq!(starts.name, "op");

    let found = machine.find(&["bin"]).unwrap();
    let described = describe(&spec, found, |_| None).unwrap();
    let text = described.lines().join("\n");
    let runs =
        "op item get <project>/<environment> --vault <org> --format json --reveal --cache=false";
    assert!(text.contains(runs), "{text}");
    assert!(text.contains("OP_SERVICE_ACCOUNT_TOKEN"), "{text}");
    assert!(text.contains(machine.op().to_str().unwrap()), "{text}");

    let read = |token: &str| {
        let env = [("OP_SERVICE_ACCOUNT_TOKEN".to_string(), token.to_string())];
        let host = Host {
            url: None,
            env: Rc::new(env.into()),
            withheld: false,
            transport: Rc::new(Silent),
            programs: Rc::new(machine.runner()),
        };
        let at = Address::new("acme", "api", "production");
        Interpreter::new(spec.clone(), None, host).read(&Ask {
            at: &at,
            environment: "production",
            now: 0,
        })
    };
    let Fetched::Body { body, .. } = read("tokenFAKE").unwrap() else {
        panic!("no body");
    };
    assert_eq!(body.keys[0].name, "KEY");
    assert_eq!(body.keys[0].value.as_deref(), Some("valueFAKE"));
    let fault = read("otherFAKE").unwrap_err();
    assert_eq!(fault.kind, Kind::ProgramFailed);

    forget(&*machine.store, "onepassword-cli").unwrap();
    let fault = read("tokenFAKE").unwrap_err();
    assert_eq!(fault.kind.exit(), 3);
    assert_eq!(fault.words.unwrap().code, "program_not_allowed");
}
