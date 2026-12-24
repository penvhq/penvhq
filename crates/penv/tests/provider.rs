//! `penv provider`. What needs no keychain runs in the real binary; what a
//! person allows is kept in one in memory, handed to the command's own code.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::cell::RefCell;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use penv::added::Added;
use penv::commands::provider::{Machine, add, rm};
use penv::config::Config;
use penv::env::Env;
use penv::error::{CliError, Exit};
use penv::programs::Runner;
use penv::providers::find_with;
use penv::vendor::Vendor;
use penv_cloud::{Address, Keychain, MemoryKeychain, NoKeychain};
use penv_providers::Folder;
use serde_json::Value;
use sha2::{Digest, Sha256};

// --- one place on disk ----------------------------------------------------------------

struct Place {
    root: PathBuf,
}

impl Place {
    /// `repo`, a repository that reads `at`, beside `home` and an empty `bin`.
    fn new(at: &str) -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("penv-provider-{}-{count}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&root);
        for dir in ["repo/.git", "repo/.penv", "home", "bin"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        let place = Place { root };
        let schema = format!("# @penv={at}\n# ---\n# @required @sensitive\nKEY=\n");
        place.write("repo/.env.schema", &schema);
        place
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.at(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// The program, as `bin/<name>`, and its sha256.
    fn program(&self, name: &str) -> String {
        fs::copy(built(), self.at("bin").join(name)).unwrap();
        self.sha256(name)
    }

    fn sha256(&self, name: &str) -> String {
        let bytes = fs::read(self.at("bin").join(name)).unwrap();
        let hash = Sha256::digest(bytes);
        hash.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Another program in the place of the first.
    fn upgrade(&self, name: &str) {
        let path = self.at("bin").join(name);
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(0);
        fs::write(path, bytes).unwrap();
    }

    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.at("bin").display())
    }

    /// The real binary in `repo`, on a machine whose keychain cannot be reached.
    fn run(&self, env: &[(&str, &str)], args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_penv"))
            .current_dir(self.at("repo"))
            .env_clear()
            .env("PATH", self.path())
            .env("HOME", self.at("home"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .envs(env.iter().copied())
            .args(args)
            .output()
            .unwrap()
    }

    /// Whether `penv run` gives its child the value the fake holds.
    fn reads(&self, env: &[(&str, &str)]) -> Output {
        let check = "test \"$KEY\" = valueFAKE && echo it-ran";
        self.run(
            env,
            &["run", "--env", "production", "--", "sh", "-c", check],
        )
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn built() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("provider-program");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/program.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let mut rustc = Command::new(rustc);
        rustc.args(["--edition", "2024", "-o"]).arg(&out);
        assert!(rustc.arg(source).status().unwrap().success());
        out
    })
}

fn said(out: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    format!("{}{}", text(&out.stdout), text(&out.stderr))
}

#[track_caller]
fn exits(out: &Output, code: i32, says: &[&str]) {
    let said = said(out);
    assert_eq!(out.status.code(), Some(code), "{said}");
    for words in says {
        assert!(said.contains(words), "{words:?} is not in {said}");
    }
    assert!(!said.contains("valueFAKE") && !said.contains("tokenFAKE"));
}

#[track_caller]
fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", said(out)))
}

/// The private provider of these tests, a Vault that is only read.
fn private(to: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/acme-vault");
    write(&penv::added::read(&from).unwrap(), to);
}

fn write(folder: &Folder, to: &Path) {
    for (path, text) in &folder.files {
        let path = to.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// A Vault on this machine, and what it was asked.
struct Fake {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn start() -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fake = Fake {
            url,
            seen: Arc::clone(&seen),
        };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                seen.lock().unwrap().push(head);
                let body =
                    r#"{"data": {"data": {"KEY": "valueFAKE"}, "metadata": {"version": 1}}}"#;
                let length = body.len();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                );
            }
        });
        fake
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

// --- the real binary ------------------------------------------------------------------

/// The refusal the binary gives here. With no login keychain in `HOME`, macOS
/// cannot say whether an approval is there; Linux has no store to ask.
fn not_allowed(code: &'static str) -> &'static str {
    if cfg!(target_os = "macos") {
        "keychain"
    } else {
        code
    }
}

#[test]
fn ls_and_show_say_what_each_provider_needs() {
    let place = Place::new("doppler:api");
    let out = place.run(&[], &["provider", "ls", "--json"]);
    exits(&out, 0, &[]);
    let listed = json(&out);
    let of = |slug: &str| {
        let all = listed["providers"].as_array().unwrap();
        all.iter().find(|one| one["slug"] == slug).unwrap().clone()
    };
    assert_eq!(of("doppler")["program"], Value::Null);
    assert_eq!(of("onepassword-cli")["program"], "op");
    assert_eq!(of("bitwarden")["builtIn"], true);

    let token = [("DOPPLER_TOKEN", "tokenFAKE")];
    let out = place.run(&token, &["provider", "show", "doppler"]);
    exits(&out, 0, &["@penv=doppler:", "DOPPLER_TOKEN"]);
    assert_eq!(json(&out)["ready"], true);
    let out = place.run(&[], &["provider", "show", "onepassword-cli", "--json"]);
    exits(&out, 0, &[not_allowed("program_not_allowed")]);
    assert_eq!(json(&out)["ready"], false);
    let out = place.run(&[], &["provider", "show", "nobody"]);
    exits(&out, 1, &["unknown_provider"]);
    let out = place.run(&[], &["provider", "show", "cloudflare.nobody"]);
    exits(&out, 1, &["cloudflare.workers"]);
    let out = place.run(&[], &["provider", "show", "penv"]);
    exits(&out, 1, &["unsupported", "penv login"]);
}

#[test]
fn new_writes_a_folder_and_test_replays_its_cases() {
    let place = Place::new("doppler:api");
    exits(&place.run(&[], &["provider", "new", "acme"]), 0, &["acme"]);
    assert!(place.at("repo/acme/provider.toml").is_file());
    exits(
        &place.run(&[], &["provider", "new", "acme"]),
        1,
        &["already there"],
    );
    exits(
        &place.run(&[], &["provider", "new", "doppler"]),
        1,
        &["no other can take its place"],
    );
    exits(&place.run(&[], &["provider", "new", "../up"]), 1, &[]);
    exits(
        &place.run(&[], &["provider", "test", "./acme"]),
        3,
        &["cases/read.toml", "field_invalid"],
    );

    private(&place.at("repo/acme-vault"));
    let out = place.run(&[], &["provider", "test", "./acme-vault", "--json"]);
    exits(&out, 0, &[]);
    assert_eq!(json(&out)["ok"], true);
    assert_eq!(
        json(&out)["next"],
        "A person adds it with penv provider add ./acme-vault."
    );
    exits(
        &place.run(&[], &["provider", "test", "onepassword-cli"]),
        0,
        &["\"ok\": true"],
    );
}

#[test]
fn new_follows_no_link_out_of_the_repository() {
    let place = Place::new("doppler:api");
    fs::create_dir_all(place.at("elsewhere")).unwrap();
    fs::create_dir_all(place.at("repo/crates/penv-providers")).unwrap();
    let link = place.at("repo/crates/penv-providers/providers");
    std::os::unix::fs::symlink(place.at("elsewhere"), link).unwrap();
    let out = place.run(&[], &["provider", "new", "acme"]);
    exits(&out, 3, &["output_outside_repo", "symbolic link"]);
    assert_eq!(fs::read_dir(place.at("elsewhere")).unwrap().count(), 0);
}

#[test]
fn an_agent_may_neither_add_nor_remove() {
    let place = Place::new("onepassword-cli:acme/api");
    let pin = place.program("op");
    private(&place.at("repo/acme-vault"));
    let ci = [("CI", "true"), ("PENV_PROGRAM_SHA256", &*pin)];
    for args in [
        &["provider", "add", "onepassword-cli", "--program", &*pin][..],
        &["provider", "add", "./acme-vault"],
        &["provider", "rm", "onepassword-cli"],
    ] {
        let flagged = [args, &["--agent"]].concat();
        exits(&place.run(&ci, &flagged), 2, &["agent_session"]);
        let marked = [&ci[..], &[("CLAUDECODE", "1")]].concat();
        exits(&place.run(&marked, args), 2, &["agent_session"]);
    }
}

#[test]
fn with_no_terminal_or_no_keychain_nothing_is_added() {
    let place = Place::new("onepassword-cli:acme/api");
    place.program("op");
    let out = place.run(&[], &["provider", "add", "onepassword-cli"]);
    exits(&out, 4, &["confirmation_required"]);

    private(&place.at("repo/acme-vault"));
    let out = place.run(&[], &["provider", "add", "./acme-vault"]);
    // macOS has its keychain without a session.
    if cfg!(target_os = "linux") {
        exits(&out, 3, &["no_keychain", "Nothing was added"]);
    }
    assert!(!place.at("home/.config/penv").exists());
    let ci = [("CI", "true")];
    let out = place.run(&ci, &["provider", "add", "./acme-vault"]);
    exits(&out, 3, &["no_keychain"]);

    let out = place.run(&[], &["provider", "add", "doppler"]);
    exits(&out, 0, &["\"builtIn\": true"]);
    let out = place.run(&[], &["provider", "add", "doppler", "--program", "00"]);
    exits(&out, 3, &["no_program"]);
}

#[test]
fn a_ci_job_pins_the_program_and_every_run_checks_it() {
    for (at, name, token) in [
        ("onepassword-cli:acme/api", "op", "OP_SERVICE_ACCOUNT_TOKEN"),
        ("bitwarden:api", "bws", "BWS_ACCESS_TOKEN"),
    ] {
        let place = Place::new(at);
        let pin = place.program(name);
        let slug = at.split(':').next().unwrap();
        let other = "0".repeat(64);
        let both = format!("{other}, {}", pin.to_uppercase());
        let token = (token, "tokenFAKE");
        let (ci, pinned) = (("CI", "true"), ("PENV_PROGRAM_SHA256", &*pin));

        exits(&place.reads(&[token, ci, pinned]), 0, &["it-ran"]);
        let several = ("PENV_PROGRAM_SHA256", &*both);
        exits(&place.reads(&[token, ci, several]), 0, &["it-ran"]);
        let refused = |env: &[(&str, &str)], code: &str| {
            let out = place.reads(env);
            exits(&out, 3, &[code]);
            assert!(!said(&out).contains("it-ran"));
        };
        // Only in CI, and never for an agent there.
        refused(&[token, pinned], not_allowed("program_not_allowed"));
        refused(
            &[token, ("CI", "false"), pinned],
            not_allowed("program_not_allowed"),
        );
        refused(
            &[token, ci, pinned, ("CLAUDECODE", "1")],
            not_allowed("program_not_allowed"),
        );
        refused(&[token, ci], not_allowed("program_not_allowed"));
        refused(
            &[token, ci, ("PENV_PROGRAM_SHA256", &other)],
            "program_changed",
        );

        let add = ["provider", "add", slug];
        exits(&place.run(&[ci], &add), 4, &["PENV_PROGRAM_SHA256"]);
        let out = place.run(&[ci], &[&add[..], &["--program", &pin]].concat());
        exits(&out, 0, &[&format!("PENV_PROGRAM_SHA256={pin}")]);
        exits(&place.run(&[ci, pinned], &add), 0, &["\"allowed\": true"]);

        place.upgrade(name);
        refused(&[token, ci, pinned], "program_changed");
        exits(&place.run(&[ci, pinned], &add), 3, &["program_changed"]);
    }
}

#[test]
fn a_repository_neither_allows_nor_supplies_a_program() {
    let place = Place::new("onepassword-cli:acme/api");
    let pin = place.program("op");
    let line = format!("PENV_PROGRAM_SHA256={pin}\n");
    for file in [
        ".env",
        ".env.local",
        ".env.production",
        ".env.production.local",
    ] {
        place.write(&format!("repo/{file}"), &line);
    }
    let env = [("CI", "true"), ("OP_SERVICE_ACCOUNT_TOKEN", "tokenFAKE")];
    let out = place.reads(&env);
    exits(&out, 3, &[not_allowed("program_not_allowed")]);
    assert!(!said(&out).contains("it-ran"));
    for file in [
        ".env",
        ".env.local",
        ".env.production",
        ".env.production.local",
    ] {
        fs::remove_file(place.at("repo").join(file)).unwrap();
    }

    // Pinned, but the only copy is the repository's own.
    fs::create_dir_all(place.at("repo/bin")).unwrap();
    fs::rename(place.at("bin/op"), place.at("repo/bin/op")).unwrap();
    let path = format!("{}:{}", place.at("repo/bin").display(), place.path());
    let pinned = [
        &env[..],
        &[("PENV_PROGRAM_SHA256", &*pin), ("PATH", &*path)],
    ];
    exits(&place.reads(&pinned.concat()), 3, &["program_not_found"]);
}

#[test]
fn a_definition_in_the_repository_is_never_loaded() {
    let fake = Fake::start();
    let place = Place::new("acme-vault:secret/api");
    for dir in [
        "repo/acme-vault",
        "repo/providers/acme-vault",
        "repo/.penv/providers/acme-vault",
        "repo/penv/providers/acme-vault",
        "repo/crates/penv-providers/providers/acme-vault",
    ] {
        private(&place.at(dir));
    }
    let env = [("VAULT_TOKEN", "tokenFAKE"), ("VAULT_ADDR", &*fake.url)];
    exits(&place.reads(&env), 1, &["unknown_provider"]);
    let out = place.run(&env, &["provider", "show", "acme-vault"]);
    exits(&out, 1, &["unknown_provider"]);
    // One planted where penv keeps its copies has no digest.
    private(&place.at("home/.config/penv/providers/acme-vault"));
    exits(
        &place.reads(&env),
        3,
        &[not_allowed("provider_not_allowed")],
    );
    let out = place.run(&env, &["provider", "ls"]);
    exits(&out, 0, &[not_allowed("provider_not_allowed")]);
    assert!(fake.requests().is_empty());
}

// --- what a person allows, in a keychain in memory ------------------------------------

struct Person {
    place: Place,
    programs: Rc<MemoryKeychain>,
    digests: Rc<MemoryKeychain>,
    env: Env,
    /// Every line the person was shown, with the question last.
    read: RefCell<Vec<String>>,
}

impl Person {
    fn new(at: &str, env: &[(&str, &str)]) -> Person {
        let place = Place::new(at);
        let path = place.path();
        let env = [&[("PATH", &*path)], env].concat();
        Person {
            env: Env::from_pairs(&env),
            place,
            programs: Rc::default(),
            digests: Rc::default(),
            read: RefCell::default(),
        }
    }

    fn added(&self) -> Added {
        Added::new(Some(self.place.at("providers")), self.digests.clone())
    }

    fn with<T>(&self, yes: bool, added: Added, act: impl FnOnce(&Machine<'_>) -> T) -> T {
        self.read.borrow_mut().clear();
        let ask = |lines: &[String], question: &str, _: &str| {
            let mut read = self.read.borrow_mut();
            read.extend(lines.iter().cloned());
            read.push(question.to_string());
            Ok(yes)
        };
        let cwd = self.place.at("repo");
        act(&Machine {
            cwd: &cwd,
            env: &self.env,
            ci: false,
            programs: self.programs.clone(),
            added,
            ask: &ask,
        })
    }

    fn add(&self, yes: bool, target: &str) -> Result<Value, CliError> {
        self.with(yes, self.added(), |machine| add(machine, target, None))
            .map(|report| report.json)
    }

    fn rm(&self, yes: bool, word: &str) -> Result<Value, CliError> {
        self.with(yes, self.added(), |machine| rm(machine, word))
            .map(|report| report.json)
    }

    #[track_caller]
    fn was_shown(&self, says: &[&str]) {
        let read = self.read.borrow().join("\n");
        for words in says {
            assert!(read.contains(words), "{words:?} is not in {read}");
        }
        assert!(!read.contains("tokenFAKE"));
    }

    /// As every read finds a provider and opens it.
    fn value(&self, word: &str) -> Result<Option<String>, CliError> {
        let chosen = find_with(word, || self.added())?;
        let vendor = Vendor::open(word, chosen, &Config::default(), &self.env)?;
        let held = vendor.read(&Address::new("secret", "api", "production"))?;
        Ok(held.keys.into_iter().next().and_then(|key| key.value))
    }
}

#[track_caller]
fn refused<T>(result: Result<T, CliError>, code: &str) -> CliError {
    let error = result.err().expect("a refusal");
    assert_eq!(error.code, code, "{}", error.message);
    error
}

#[test]
fn a_person_allows_a_program_and_takes_it_back() {
    let person = Person::new("onepassword-cli:acme/api", &[]);
    let sha256 = person.place.program("op");
    let check = || {
        let runner = Runner::new(person.programs.clone(), None);
        runner.check("onepassword-cli", "op")
    };
    refused(person.add(false, "onepassword-cli"), "cancelled");
    assert!(person.programs.items().is_empty());
    refused(check(), "program_not_allowed");

    let done = person.add(true, "onepassword-cli").unwrap();
    assert_eq!(done["sha256"], &*sha256);
    let program = person.place.at("bin/op");
    person.was_shown(&[
        &sha256,
        program.to_str().unwrap(),
        "op item get",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "It runs as you.",
        "Allow it on this machine?",
    ]);
    assert_eq!(check().unwrap().path, program);

    person.place.upgrade("op");
    refused(check(), "program_changed");
    person.add(true, "onepassword-cli").unwrap();
    check().unwrap();

    refused(person.rm(false, "onepassword-cli"), "cancelled");
    check().unwrap();
    person.rm(true, "onepassword-cli").unwrap();
    refused(check(), "program_not_allowed");
    refused(person.rm(true, "onepassword-cli"), "nothing_to_remove");
}

#[test]
fn a_private_provider_is_read_from_the_copy_a_person_added() {
    let fake = Fake::start();
    let env = [("VAULT_TOKEN", "tokenFAKE"), ("VAULT_ADDR", &*fake.url)];
    let elsewhere = [
        ("VAULT_NAMESPACE", "nsFAKE"),
        ("VAULT_ADDR", "https://v.test"),
    ];
    let person = Person::new("acme-vault:secret/api", &elsewhere);
    private(&person.place.at("repo/acme-vault"));
    refused(person.add(false, "./acme-vault"), "cancelled");
    person.was_shown(&[
        "setting  VAULT_NAMESPACE is set",
        "VAULT_ADDR=https://v.test",
    ]);
    assert!(!person.read.borrow().join("\n").contains("nsFAKE"));

    let person = Person::new("acme-vault:secret/api", &env);
    let folder = person.place.at("repo/acme-vault");
    private(&folder);
    refused(person.value("acme-vault"), "unknown_provider");
    refused(person.add(false, "./acme-vault"), "cancelled");
    refused(person.value("acme-vault"), "unknown_provider");

    let done = person.add(true, "./acme-vault").unwrap();
    assert_eq!(done["credentials"][0], "VAULT_TOKEN");
    person.was_shown(&[
        "asks     <VAULT_ADDR>",
        "sends    VAULT_TOKEN",
        &format!("setting  VAULT_ADDR={}", fake.url),
        "setting  VAULT_NAMESPACE is not set",
        "Add it on this machine?",
    ]);
    let read = || person.value("acme-vault");
    assert_eq!(read().unwrap().as_deref(), Some("valueFAKE"));
    assert!(fake.requests()[0].starts_with("GET /v1/secret/data/api/production "));

    // The repository's folder no longer matters; penv's copy does.
    fs::remove_dir_all(&folder).unwrap();
    read().unwrap();
    let asked = fake.requests().len();
    let mine = person.place.at("providers/acme-vault");
    let toml = fs::read_to_string(mine.join("provider.toml")).unwrap();
    for (file, text) in [
        ("provider.toml", toml.replace("X-Vault-Token", "X-Other")),
        ("cases/extra.toml", String::new()),
    ] {
        fs::write(mine.join(file), text).unwrap();
        let error = refused(read(), "provider_changed");
        assert_eq!(error.exit, Exit::Validation);
        if file == "provider.toml" {
            fs::write(mine.join(file), &toml).unwrap();
        } else {
            fs::remove_file(mine.join(file)).unwrap();
        }
        assert_eq!(
            fake.requests().len(),
            asked + usize::from(file != "provider.toml")
        );
        read().unwrap();
    }

    // Added again, with another definition, it takes the place of the first.
    private(&folder);
    fs::write(folder.join("provider.toml"), format!("# 2\n{toml}")).unwrap();
    person.add(true, "./acme-vault").unwrap();
    person.was_shown(&["takes the place of the acme-vault you added before"]);
    read().unwrap();

    person.rm(true, "acme-vault").unwrap();
    assert!(!mine.exists() && person.digests.items().is_empty());
    refused(read(), "unknown_provider");
    refused(person.rm(true, "acme-vault"), "nothing_to_remove");
}

#[test]
fn a_folder_that_may_not_be_added_is_refused_before_anyone_is_asked() {
    let person = Person::new("acme:api", &[]);
    let place = &person.place;
    private(&place.at("repo/doppler"));
    write(
        &Folder::built_in("onepassword-cli").unwrap(),
        &place.at("repo/acme-op"),
    );
    private(&place.at("repo/acme-broken"));
    let case = place.at("repo/acme-broken/cases/read.toml");
    let text = fs::read_to_string(&case).unwrap();
    fs::write(&case, text.replace("GET /v1/", "GET /v2/")).unwrap();
    private(&place.at("repo/acme-linked"));
    let linked = place.at("repo/acme-linked/provider.toml");
    fs::remove_file(&linked).unwrap();
    std::os::unix::fs::symlink(place.at("repo/doppler/provider.toml"), &linked).unwrap();
    private(&place.at("repo/Acme Vault"));

    for (target, code) in [
        ("./doppler", "exists"),
        ("./acme-op", "unsupported"),
        ("./acme-broken", "provider_invalid"),
        ("./acme-linked", "symlink"),
        ("./Acme Vault", "field_invalid"),
        ("./absent", "unknown_provider"),
    ] {
        refused(person.add(true, target), code);
        assert!(person.read.borrow().is_empty(), "{target} was asked about");
    }

    private(&place.at("repo/acme-vault"));
    let none: Rc<dyn Keychain> = Rc::new(NoKeychain);
    let added = Added::new(Some(place.at("providers")), none);
    let result = person.with(true, added, |machine| add(machine, "./acme-vault", None));
    refused(result, "no_keychain");
    assert!(person.read.borrow().is_empty());
    assert!(!place.at("providers").exists() && person.digests.items().is_empty());
}

#[test]
fn a_built_in_name_wins_over_a_copy() {
    let person = Person::new("doppler:api", &[]);
    private(&person.place.at("providers/doppler"));
    let chosen = find_with("doppler", || panic!("the copies were looked at")).unwrap();
    assert_eq!(chosen.spec.title, "Doppler");
    assert!(person.added().slugs().is_empty());
}
