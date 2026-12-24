//! `penv set`, `unset` and `push` to a vendor, end to end: the binary writes to
//! one in this process, and only when the contract's consent allows it.
#![cfg(unix)]

#[path = "common/vendor.rs"]
mod common;
#[path = "common/pty.rs"]
mod pty;

use std::io::{Read, Write};
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Map, Value, json};

const NEW_URL: &str = "postgres://FAKE_db_url_NEW2";
const NEW_KEY: &str = "sk_test_FAKENEW2";
const AT: &str = "vault:secret/api/production";

/// Vault's document, its version, and how many requests came before.
struct Doc {
    data: Map<String, Value>,
    version: u64,
    asked: usize,
}

type Shared = Arc<Mutex<Doc>>;

/// A Vault that keeps what it is sent. `before` runs ahead of each request.
fn vault_with(data: Value, before: fn(&mut Doc, &Got) -> Option<Answer>) -> (Fake, Shared) {
    let doc = Arc::new(Mutex::new(Doc {
        data: data.as_object().unwrap().clone(),
        version: 3,
        asked: 0,
    }));
    let state = doc.clone();
    let fake = Fake::loopback(move |got| {
        assert!(got.target.starts_with("/v1/secret/data/api/pro"), "{got:?}");
        let mut doc = state.lock().unwrap();
        doc.asked += 1;
        if let Some(answer) = before(&mut doc, got) {
            return answer;
        }
        if got.method == "GET" {
            let (data, version) = (&doc.data, doc.version);
            return ok(json!({ "data": { "data": data, "metadata": { "version": version } } }));
        }
        let body: Value = serde_json::from_str(&got.body).unwrap();
        if body["options"]["cas"] != json!(doc.version) {
            return Answer(400, "{\"errors\":[\"vendor words\"]}".into());
        }
        doc.data = body["data"].as_object().unwrap().clone();
        doc.version += 1;
        ok(json!({ "data": { "version": doc.version } }))
    });
    (fake, doc)
}

fn vault() -> (Fake, Shared) {
    let data = json!({ "DATABASE_URL": URL, "OTHER_TEAM": { "kept": ["FAKE", 1] } });
    vault_with(data, |_, _| None)
}

/// A place with values to push to production.
fn at_vault(fake: &Fake) -> Place {
    let (addr, token) = (fake.url(), CREDENTIAL);
    let env = [("VAULT_ADDR", &*addr), ("VAULT_TOKEN", token)];
    let values = format!("API_KEY={NEW_KEY}\nDATABASE_URL='{NEW_URL}'\n");
    Place::new("vault:secret/api", &env).with(".env.production", &values)
}

fn piped(place: &Place, args: &[&str], value: &str) -> Output {
    let mut command = place.command(args);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    // A command that refuses first never reads it.
    let _ = child.stdin.take().unwrap().write_all(value.as_bytes());
    child.wait_with_output().unwrap()
}

/// Every request that is not a read.
fn writes(fake: &Fake) -> Vec<Got> {
    let requests = fake.requests().into_iter();
    requests.filter(|got| got.method != "GET").collect()
}

/// Nothing sent anywhere it should not be, and no value on any screen.
#[track_caller]
fn clean(fake: &Fake, said: &str) {
    kept_from_vendor(fake);
    for value in [
        URL,
        KEY,
        NEW_URL,
        NEW_KEY,
        CREDENTIAL,
        PENV_TOKEN,
        "vendor words",
    ] {
        assert!(!said.contains(value), "{value} was printed in {said}");
    }
}

fn parsed(bytes: &[u8]) -> Value {
    let text = String::from_utf8_lossy(bytes);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// The JSON refusal of a write nobody confirmed.
#[track_caller]
fn unconfirmed(out: &Output, command: &str) -> Value {
    exits(out, 4, &[]);
    let error = parsed(&out.stderr);
    assert_eq!(error["error"], "confirmation_required");
    assert_eq!(error["command"], command);
    assert!(error["plan"]["keys"][0]["action"].is_string(), "{error}");
    error
}

/// The binary with a terminal at all three ends. `answers` are typed when the
/// words before them are on it.
fn at_a_terminal(place: &Place, args: &[&str], answers: &[(&str, &str)]) -> (Option<i32>, String) {
    let (mut master, slave) = pty::open_pty();
    let end = || {
        let mut file = std::fs::OpenOptions::new();
        file.read(true).write(true).open(&slave).unwrap()
    };
    let held = end();
    let mut child = place
        .command(args)
        .env("TERM", "xterm-256color")
        .stdin(end())
        .stdout(end())
        .stderr(end())
        .spawn()
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (log, mut reader) = (seen.clone(), master.try_clone().unwrap());
    std::thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        while let Ok(n @ 1..) = reader.read(&mut buffer) {
            log.lock().unwrap().extend_from_slice(&buffer[..n]);
        }
    });
    let text = || String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    let deadline = Instant::now() + Duration::from_secs(60);
    for (after, typed) in answers {
        while !text().contains(after) {
            let ended = child.try_wait().unwrap().is_some();
            assert!(
                !ended && Instant::now() < deadline,
                "no {after:?} in {}",
                text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        master.write_all(format!("{typed}\n").as_bytes()).unwrap();
    }
    let status = child.wait().unwrap();
    // What it wrote last is still on its way to the reader.
    std::thread::sleep(Duration::from_millis(200));
    drop(held);
    (status.code(), text())
}

// --- one document ------------------------------------------------------------------------

#[test]
fn a_person_sees_the_plan_says_yes_and_the_document_is_put_back_whole() {
    let (fake, doc) = vault();
    let place = at_vault(&fake);
    let (code, screen) = at_a_terminal(
        &place,
        &["push", "--env", "production"],
        &[("Write 2 keys? [y/N]", "y")],
    );
    assert_eq!(code, Some(0), "{screen}");
    let host = fake.url();
    for words in [
        "HashiCorp Vault  secret/api/production",
        &host,
        "VAULT_ADDR",
        "new       API_KEY",
        "replace   DATABASE_URL",
        "not here  OTHER_TEAM    stays",
        "stored 2 keys, read back and equal",
        "kept .env.production: delete it if you need nothing else in it",
    ] {
        assert!(screen.contains(words), "{words:?} is not in {screen}");
    }
    clean(&fake, &screen);
    assert_eq!(writes(&fake).len(), 1);
    let doc = doc.lock().unwrap();
    assert_eq!(
        Value::from(doc.data.clone()),
        json!({ "API_KEY": NEW_KEY, "DATABASE_URL": NEW_URL, "OTHER_TEAM": { "kept": ["FAKE", 1] } })
    );
    assert!(
        place.read(".env.production").contains(NEW_KEY),
        "the file stays"
    );
}

#[test]
fn anything_but_yes_sends_nothing() {
    let (fake, _) = vault();
    let place = at_vault(&fake);
    for answer in ["", "n", "yep"] {
        // A place named with --to does not answer for a person who can.
        let args = ["unset", "DATABASE_URL", "--to", AT];
        let (code, screen) = at_a_terminal(&place, &args, &[("Delete 1 key? [y/N]", answer)]);
        assert_eq!(code, Some(1), "{screen}");
        assert!(screen.contains("nothing was sent"), "{screen}");
        clean(&fake, &screen);
    }
    assert!(writes(&fake).is_empty());
}

#[test]
fn a_value_is_typed_hidden_and_a_new_key_gets_its_block() {
    let (fake, doc) = vault();
    let place = at_vault(&fake);
    let (code, screen) = at_a_terminal(
        &place,
        &["set", "NEW_TOKEN", "--env", "production"],
        &[("NEW_TOKEN: ", NEW_KEY), ("Write 1 key? [y/N]", "y")],
    );
    assert_eq!(code, Some(0), "{screen}");
    clean(&fake, &screen);
    assert_eq!(doc.lock().unwrap().data["NEW_TOKEN"], NEW_KEY);
    assert!(place.read(".env.schema").contains("NEW_TOKEN="));
}

#[test]
fn a_key_that_moved_after_the_plan_is_a_conflict_and_is_not_replaced() {
    // Ahead of the read that the write starts with, and then of the write itself.
    let moves: [fn(&mut Doc, &Got) -> Option<Answer>; 2] = [
        |doc, _| {
            if doc.asked == 2 {
                doc.data
                    .insert("DATABASE_URL".into(), json!("somebody_FAKE"));
                doc.version += 1;
            }
            None
        },
        |doc, got| {
            if got.method == "POST" {
                doc.data
                    .insert("DATABASE_URL".into(), json!("somebody_FAKE"));
                doc.version += 1;
            }
            None
        },
    ];
    for (posts, before) in moves.into_iter().enumerate() {
        let (fake, doc) = vault_with(json!({ "DATABASE_URL": URL }), before);
        let place = at_vault(&fake);
        let out = place.run(&["push", "--env", "production", "--to", AT]);
        exits(
            &out,
            1,
            &["\"conflict\"", "DATABASE_URL changed in HashiCorp Vault"],
        );
        clean(&fake, &said(&out));
        assert_eq!(writes(&fake).len(), posts);
        assert_eq!(doc.lock().unwrap().data["DATABASE_URL"], "somebody_FAKE");
    }
}

#[test]
fn a_document_somebody_else_changed_elsewhere_is_written_once_more() {
    let (fake, doc) = vault_with(json!({ "DATABASE_URL": URL }), |doc, got| {
        if got.method == "POST" && !doc.data.contains_key("THEIRS") {
            doc.data.insert("THEIRS".into(), json!("theirs_FAKE"));
            doc.version += 1;
        }
        None
    });
    let out = at_vault(&fake).run(&["push", "--env", "production", "--to", AT]);
    exits(&out, 0, &[]);
    assert_eq!(writes(&fake).len(), 2);
    let doc = doc.lock().unwrap();
    assert_eq!(doc.data["THEIRS"], "theirs_FAKE");
    assert_eq!(doc.data["DATABASE_URL"], NEW_URL);
}

#[test]
fn a_write_with_no_answer_is_read_back_and_unknown_when_that_fails_too() {
    // Nothing answers from the write on.
    let (fake, _) = vault_with(json!({ "DATABASE_URL": URL }), |doc, got| {
        if got.method == "POST" {
            doc.version = 0;
        }
        (doc.version == 0).then(|| Answer(0, String::new()))
    });
    let to = ["--to", AT];
    let args = ["push", "--env", "production", to[0], to[1]];
    let out = at_vault(&fake).run(&args);
    exits(
        &out,
        5,
        &[
            "Unknown API_KEY, DATABASE_URL.",
            "Check there, then run the command again.",
        ],
    );
    clean(&fake, &said(&out));
    assert_eq!(writes(&fake).len(), 1, "a write is never sent again");
    let keys = &parsed(&out.stderr)["keys"];
    assert_eq!(keys[0], json!({ "key": "API_KEY", "outcome": "unknown" }));

    // It took the write and said nothing: what is there decides.
    let (fake, _) = vault_with(json!({ "DATABASE_URL": URL }), |doc, got| {
        (got.method == "POST").then(|| {
            let body: Value = serde_json::from_str(&got.body).unwrap();
            doc.data = body["data"].as_object().unwrap().clone();
            Answer(0, String::new())
        })
    });
    let out = at_vault(&fake).run(&args);
    exits(&out, 0, &["\"stored\""]);
    assert_eq!(writes(&fake).len(), 1);

    // It never arrived, or not yet: a key that is not there says nothing.
    let (fake, _) = vault_with(json!({ "DATABASE_URL": URL }), |_, got| {
        (got.method == "POST").then(|| Answer(0, String::new()))
    });
    let out = at_vault(&fake).run(&args);
    exits(&out, 5, &["Not stored DATABASE_URL. Unknown API_KEY."]);
    clean(&fake, &said(&out));
}

// --- consent -------------------------------------------------------------------------------

#[test]
fn an_agent_never_writes_whatever_it_passes() {
    let (fake, _) = vault();
    let place = at_vault(&fake);
    let push = format!("penv push --env production --to {AT}");
    let set = format!("penv set API_KEY --to {AT}");
    let by_marker = |args: &[&str]| {
        let mut command = place.command(args);
        command
            .env("CLAUDECODE", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let to = ["--to", AT];
    for (args, command) in [
        (
            vec!["push", "--env", "production"],
            "penv push --env production",
        ),
        (vec!["push", "--env", "production", to[0], to[1]], &*push),
        (vec!["set", "API_KEY", to[0], to[1]], &*set),
        (
            vec!["set", "API_KEY", "--env", "production"],
            "penv set API_KEY --env production",
        ),
        (
            vec!["unset", "DATABASE_URL", "--env", "production"],
            "penv unset DATABASE_URL --env production",
        ),
    ] {
        let out = by_marker(&args);
        let error = unconfirmed(&out, command);
        assert!(error["fix"].as_str().unwrap().contains(command));
        clean(&fake, &said(&out));

        let mut flagged = vec!["--agent"];
        flagged.extend(&args);
        let out = piped(&place, &flagged, NEW_KEY);
        unconfirmed(&out, command);
        clean(&fake, &said(&out));
    }
    // A terminal is no person, and is never asked anything.
    for args in [
        &["push", to[0], to[1]][..],
        &["set", "API_KEY", to[0], to[1]],
    ] {
        let mut place = at_vault(&fake);
        place.env.push(("AI_AGENT".into(), "bot".into()));
        let (code, screen) = at_a_terminal(&place, args, &[]);
        assert_eq!(code, Some(4), "{screen}");
        assert!(screen.contains("confirmation_required") && !screen.contains("[y/N]"));
        clean(&fake, &screen);
    }
    assert!(writes(&fake).is_empty());
}

#[test]
fn without_a_terminal_or_in_ci_the_place_has_to_be_named() {
    let (fake, _) = vault();
    let mut place = at_vault(&fake);
    let command = format!("penv push --env production --to {AT}");
    let out = place.run(&["push", "--env", "production"]);
    let error = unconfirmed(&out, &command);
    let plan = &error["plan"];
    assert_eq!(plan["to"], AT);
    assert_eq!(plan["hostFrom"], json!(["VAULT_ADDR"]));
    assert_eq!(
        plan["keys"][1],
        json!({ "key": "DATABASE_URL", "action": "replace" })
    );
    assert_eq!(plan["stays"], json!([{ "key": "OTHER_TEAM" }]));
    clean(&fake, &said(&out));

    // A CI job with a terminal has nobody at it either.
    place.env.push(("CI".into(), "true".into()));
    let (code, screen) = at_a_terminal(&place, &["push", "--env", "production"], &[]);
    assert_eq!(code, Some(4), "{screen}");
    assert!(screen.contains(&command), "{screen}");

    // Another provider's place, and what is no place.
    let to = |to: &str| place.run(&["push", "--env", "production", "--to", to]);
    exits(
        &to("doppler:api/production"),
        4,
        &["confirmation_required", "--to names doppler"],
    );
    exits(
        &to("production"),
        3,
        &["invalid_to", "--to vault:acme/api/production."],
    );
    assert!(writes(&fake).is_empty());

    let out = to(AT);
    exits(&out, 0, &["\"stored\""]);
    assert_eq!(parsed(&out.stdout)["address"], "secret/api/production");
    clean(&fake, &said(&out));
    assert_eq!(writes(&fake).len(), 1);
    // And again: the same values are not sent twice.
    exits(&to(AT), 0, &["\"unchanged\""]);
    assert_eq!(writes(&fake).len(), 1);
}

#[test]
fn a_dry_run_shows_the_plan_to_anyone_and_sends_no_write() {
    let (fake, _) = vault();
    let place = at_vault(&fake);
    for args in [
        &["push", "--env", "production", "--dry-run"][..],
        &["push", "--to", AT, "--dry-run"],
        &["set", "API_KEY", "--env", "production", "--dry-run"],
        &["unset", "DATABASE_URL", "--env", "production", "--dry-run"],
        &["--agent", "push", "--env", "production", "--dry-run"],
        &[
            "--agent",
            "set",
            "API_KEY",
            "--env",
            "production",
            "--dry-run",
        ],
    ] {
        let out = piped(&place, args, NEW_KEY);
        exits(&out, 0, &["\"dryRun\": true", "\"action\""]);
        clean(&fake, &said(&out));
        let mut text = args.to_vec();
        text.retain(|arg| *arg != "--agent");
        text.extend(["--format", "text"]);
        let out = piped(&place, &text, NEW_KEY);
        exits(
            &out,
            0,
            &["HashiCorp Vault  secret/api/production", "nothing was sent"],
        );
        clean(&fake, &said(&out));
    }
    assert!(writes(&fake).is_empty());
}

// --- names, settings and the files ------------------------------------------------------------

const MAPS: &str = "[providers.vault.environments]\nproduction = \"prod-eu\"\n\n[providers.vault.keys]\nDATABASE_URL = \"db-url\"\n";

#[test]
fn the_configs_names_are_used_and_shown_and_a_literal_place_ignores_them() {
    let (fake, doc) = vault_with(json!({ "db-url": URL }), |_, _| None);
    let place = at_vault(&fake).with(".penv/config.toml", MAPS);
    let (code, screen) = at_a_terminal(&place, &["push", "--env", "production"], &[("[y/N]", "y")]);
    assert_eq!(code, Some(0), "{screen}");
    for words in [
        "secret/api/prod-eu",
        "for production (.penv/config.toml)",
        "as db-url (.penv/config.toml)",
    ] {
        assert!(screen.contains(words), "{words:?} is not in {screen}");
    }
    assert!(
        fake.requests()
            .iter()
            .all(|got| got.target.ends_with("/prod-eu"))
    );
    assert_eq!(doc.lock().unwrap().data["db-url"], NEW_URL);
    let seen = fake.requests().len();

    let out = place.run(&["unset", "DATABASE_URL", "--env", "production"]);
    let error = unconfirmed(
        &out,
        "penv unset DATABASE_URL --to vault:secret/api/prod-eu",
    );
    assert_eq!(error["plan"]["keys"][0]["as"], "db-url");
    assert!(error["fix"].as_str().unwrap().contains("are not used"));

    let out = place.run(&["push", "--to", AT, "--format", "text"]);
    exits(&out, 0, &["--to is the vendor's own address"]);
    clean(&fake, &said(&out));
    let requests = fake.requests();
    assert!(
        requests[seen + 1..]
            .iter()
            .all(|got| got.target.ends_with("/production"))
    );
    let doc = doc.lock().unwrap();
    assert_eq!(doc.data["DATABASE_URL"], NEW_URL);
}

#[test]
fn a_name_the_config_gives_to_another_key_is_not_written() {
    let (fake, _) = vault();
    let config = "[providers.vault.keys]\nDATABASE_URL = \"API_KEY\"\n";
    let place = at_vault(&fake).with(".penv/config.toml", config);
    let out = piped(
        &place,
        &["set", "API_KEY", "--env", "production", "--dry-run"],
        NEW_KEY,
    );
    exits(&out, 3, &["name_taken", "DATABASE_URL"]);
    assert!(fake.requests().is_empty());
}

#[test]
fn a_host_only_the_config_names_is_not_written_to() {
    let (fake, _) = vault();
    let config = format!("[providers.vault]\nurl = \"{}\"\n", fake.url());
    let mut place = at_vault(&fake).with(".penv/config.toml", &config);
    place.env.retain(|(name, _)| name != "VAULT_ADDR");
    for args in [
        &["push", "--to", AT][..],
        &["push", "--env", "production", "--dry-run"],
    ] {
        exits(&place.run(args), 5, &["credential_withheld", "VAULT_ADDR"]);
    }
    assert!(fake.requests().is_empty());
}

#[test]
fn a_push_sends_computed_text_alone_and_deletes_nothing() {
    let (fake, doc) = vault();
    let schema =
        "# @penv=vault:secret/api\n\n# @type=string\nDATABASE_URL=\n\n# @type=port\nPORT=3000\n";
    let values = format!(
        "# a comment_FAKE\nHOST=db.acme.test\nDATABASE_URL=\"postgres://$HOST/app\"\nEMPTY=\nLOCAL_SEED=random(length=32)\nSHARED=penv(staging/API_KEY)\nAPI_KEY={NEW_KEY}\n"
    );
    let place = at_vault(&fake)
        .with(".env.schema", schema)
        .with(".env.production", &values);
    let out = place.run(&["push", "--to", AT]);
    exits(&out, 0, &["\"LOCAL_SEED\"", "\"SHARED\""]);
    clean(&fake, &said(&out));
    let sent = doc.lock().unwrap().data.clone();
    let mut names: Vec<&str> = sent.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["API_KEY", "DATABASE_URL", "HOST", "OTHER_TEAM"]);
    assert_eq!(sent["DATABASE_URL"], "postgres://db.acme.test/app");
    assert_eq!(place.read(".env.production"), values);

    // What is computed from a line that stays cannot be computed here.
    let values = "SEED=random(length=32)\nAPI_KEY=\"x-$SEED\"\n";
    let place = place.with(".env.production", values);
    let count = fake.requests().len();
    exits(&place.run(&["push", "--to", AT]), 3, &["API_KEY"]);
    let out = place.run(&["push", "--env", "production", "--prune"]);
    exits(&out, 1, &["unsupported", "--prune"]);
    assert_eq!(fake.requests().len(), count);
}

/// What only the shell that pushes holds.
const SHELL: &str = "ghp_FAKEfromthisshell";

#[test]
fn a_line_computed_from_the_shell_alone_is_refused_with_no_request() {
    let (fake, doc) = vault();
    let schema = "# @penv=vault:secret/api\n\n# @type=string\nVIA=$GITHUB_TOKEN\n";
    let mut place = at_vault(&fake).with(".env.schema", schema);
    place.env.push(("GITHUB_TOKEN".into(), SHELL.into()));
    for line in [
        "LOG_TAG=$GITHUB_TOKEN",
        "LOG_TAG=\"x-${GITHUB_TOKEN:-none}\"",
        "LOG_TAG=concat(a, $GITHUB_TOKEN)",
        // Through a default of the schema, and where it only decides.
        "LOG_TAG=$VIA",
        "LOG_TAG=if($GITHUB_TOKEN, ci, laptop)",
    ] {
        place = place.with(".env.production", &format!("HOST=db.acme.test\n{line}\n"));
        for args in [
            &["push", "--to", AT][..],
            &["push", "--to", AT, "--dry-run"],
        ] {
            let out = place.run(args);
            exits(
                &out,
                3,
                &[
                    "value_from_environment",
                    "LOG_TAG",
                    "GITHUB_TOKEN",
                    "penv set LOG_TAG",
                ],
            );
            assert!(!said(&out).contains(SHELL), "{line}");
        }
    }
    assert!(fake.requests().is_empty());

    // The files' own references work, and a file's value wins over the shell's.
    let values = "GITHUB_TOKEN=file_FAKE\nHOST=db.acme.test\nLOG_TAG=\"$HOST-$GITHUB_TOKEN\"\nLIT='$HOME'\nOR=${NOT_SET_HERE:-or}\n";
    let place = place.with(".env.production", values);
    exits(&place.run(&["push", "--to", AT]), 0, &["\"stored\""]);
    let sent = doc.lock().unwrap().data.clone();
    assert_eq!(sent["LOG_TAG"], "db.acme.test-file_FAKE");
    assert_eq!((&sent["LIT"], &sent["OR"]), (&json!("$HOME"), &json!("or")));
}

#[test]
fn an_address_that_would_not_show_as_itself_is_refused_before_it_is_shown() {
    let (fake, _) = vault();
    for mapped in ["prod\\u001b[2Kuction", "prod\\u202enoitcu", "prod\\u061cx"] {
        let config = format!("[providers.vault.environments]\nproduction = \"{mapped}\"\n");
        let place = at_vault(&fake).with(".penv/config.toml", &config);
        let args = ["set", "API_KEY", "--env", "production"];
        let (code, screen) = at_a_terminal(&place, &args, &[]);
        assert_eq!(code, Some(3), "{screen}");
        assert!(screen.contains("character penv does not send"), "{screen}");
        assert!(!screen.contains("API_KEY: "), "a value was asked for");
        for raw in ["\u{1b}[2Ku", "\u{202e}", "\u{61c}"] {
            assert!(!screen.contains(raw), "{screen:?}");
        }
        let out = place.run(&["push", "--env", "production", "--dry-run"]);
        exits(&out, 3, &["invalid_provider_input", ".penv/config.toml"]);
    }
    assert!(fake.requests().is_empty());
}

#[test]
fn a_setting_is_said_to_be_set_and_only_the_host_is_shown() {
    let (fake, _) = vault();
    let mut place = at_vault(&fake);
    let secret = "hvs.FAKEinthewrongvariable";
    place.env.push(("VAULT_NAMESPACE".into(), secret.into()));
    let push = ["push", "--env", "production", "--dry-run"];
    let out = place.run(&push);
    exits(&out, 0, &["\"dryRun\": true"]);
    assert!(!said(&out).contains(secret));
    let plan = &parsed(&out.stdout)["plan"];
    assert!(
        fake.url()
            .ends_with(plan["host"].as_str().unwrap().trim_start_matches("http://"))
    );
    assert_eq!(
        plan["settings"],
        json!([{ "name": "namespace", "variable": "VAULT_NAMESPACE", "default": false }])
    );
    let out = place.run(&[&push[..], &["--format", "text"]].concat());
    exits(&out, 0, &["is set", "VAULT_NAMESPACE", "VAULT_ADDR"]);
    assert!(!said(&out).contains(secret));
}

// --- Ctrl-C ----------------------------------------------------------------------------------

fn interrupt(child: &std::process::Child) {
    let id = child.id().to_string();
    let mut kill = std::process::Command::new("kill");
    assert!(kill.args(["-INT", &id]).status().unwrap().success());
}

/// Waits for what another thread or process has to do first.
#[track_caller]
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ctrl_c_during_a_write_says_that_it_may_have_arrived() {
    use std::os::unix::process::ExitStatusExt;
    for format in ["json", "text"] {
        let (fake, _) = vault_with(json!({ "DATABASE_URL": URL }), |_, got| {
            if got.method == "POST" {
                std::thread::sleep(Duration::from_secs(20));
            }
            None
        });
        let place = at_vault(&fake);
        let mut command = place.command(&["push", "--to", AT, "--format", format]);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        until("write", || !writes(&fake).is_empty());
        interrupt(&child);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.signal(), Some(2), "it still dies of the signal");
        let said = said(&out);
        for words in [
            "the write may have arrived",
            "Check secret/api/production in HashiCorp Vault",
        ] {
            assert!(said.contains(words), "{words:?} is not in {said}");
        }
        if format == "json" {
            let last = said.rfind("\n{").unwrap();
            assert_eq!(parsed(&said.as_bytes()[last..])["error"], "interrupted");
        }
        clean(&fake, &said);
    }
}

#[test]
fn ctrl_c_at_the_hidden_prompt_gives_the_echo_back() {
    use std::os::unix::process::ExitStatusExt;
    let (fake, _) = vault();
    let place = at_vault(&fake);
    let (_master, slave) = pty::open_pty();
    let end = || {
        let mut file = std::fs::OpenOptions::new();
        file.read(true).write(true).open(&slave).unwrap()
    };
    let held = end();
    let echoes = || {
        let mut stty = std::process::Command::new("stty");
        let out = stty.arg("-a").stdin(end()).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.contains("echo"), "{text}");
        !text.split_whitespace().any(|word| word == "-echo")
    };
    assert!(echoes());
    let mut child = place
        .command(&["set", "NEW_TOKEN", "--env", "production"])
        .env("TERM", "xterm-256color")
        .stdin(end())
        .stdout(end())
        .stderr(end())
        .spawn()
        .unwrap();
    until("hidden prompt", || !echoes());
    interrupt(&child);
    assert_eq!(child.wait().unwrap().signal(), Some(2));
    assert!(
        echoes(),
        "the shell got a terminal that hides what is typed"
    );
    drop(held);
    assert!(writes(&fake).is_empty());
}

// --- a request for each key ------------------------------------------------------------------

/// A Doppler that keeps what it is sent, and refuses to delete `STUCK`.
fn doppler(data: Value) -> (Fake, Arc<Mutex<Map<String, Value>>>) {
    let data = Arc::new(Mutex::new(data.as_object().unwrap().clone()));
    let state = data.clone();
    let fake = Fake::named("api.doppler.com", move |got| {
        let mut data = state.lock().unwrap();
        match got.method.as_str() {
            "GET" => {
                let all = data.iter();
                let all = all.map(|(k, v)| (k.clone(), json!({ "raw": "x", "computed": v })));
                ok(json!({ "secrets": all.collect::<Map<_, _>>() }))
            }
            "POST" => {
                let body: Value = serde_json::from_str(&got.body).unwrap();
                assert_eq!(body["project"], "api");
                data.extend(body["secrets"].as_object().unwrap().clone());
                ok(json!({}))
            }
            _ if got.target.contains("name=STUCK") => Answer(403, "vendor words".into()),
            _ => {
                let name = got.target.split("&name=").nth(1).unwrap();
                data.remove(name);
                Answer(204, String::new())
            }
        }
    });
    (fake, data)
}

fn at_doppler(fake: &Fake) -> Place {
    Place::new("doppler:api", &[("DOPPLER_TOKEN", CREDENTIAL)]).through(fake)
}

#[test]
fn set_and_unset_change_one_key_and_leave_the_others() {
    let (fake, data) = doppler(json!({ "DATABASE_URL": URL, "OTHER": "other_FAKE" }));
    let place = at_doppler(&fake);
    exits(
        &place.run(&["push", "--to", "prd"]),
        3,
        &["invalid_to", "--to doppler:api/production."],
    );
    let to = ["--to", "doppler:api/prd"];
    let out = piped(&place, &["set", "API_KEY", to[0], to[1]], NEW_KEY);
    exits(&out, 0, &["\"stored\"", "\"schemaAdded\": false"]);
    clean(&fake, &said(&out));
    let sent: Value = serde_json::from_str(&writes(&fake)[0].body).unwrap();
    assert_eq!(sent["secrets"], json!({ "API_KEY": NEW_KEY }));

    let out = place.run(&["unset", "DATABASE_URL", to[0], to[1]]);
    exits(&out, 0, &["\"deleted\""]);
    clean(&fake, &said(&out));
    let names: Vec<String> = data.lock().unwrap().keys().cloned().collect();
    assert_eq!(names, ["API_KEY", "OTHER"]);

    let out = place.run(&["unset", "DATABASE_URL", to[0], to[1], "--format", "text"]);
    exits(&out, 0, &["not here  DATABASE_URL", "nothing to write"]);
    assert_eq!(writes(&fake).len(), 2);
}

#[test]
fn a_refused_request_says_which_key_and_none_of_the_vendors_words() {
    let (fake, _) = doppler(json!({ "STUCK": URL }));
    let out = at_doppler(&fake).run(&["unset", "STUCK", "--to", "doppler:api/prd"]);
    exits(&out, 6, &["env_refused", "Refused STUCK."]);
    clean(&fake, &said(&out));
    assert_eq!(writes(&fake).len(), 1);

    let place = at_doppler(&fake);
    let out = piped(
        &place,
        &["set", "API_KEY", "--env", "prd", "--dry-run"],
        "a${B}_FAKE",
    );
    exits(
        &out,
        3,
        &["value_refused", "API_KEY holds", "Nothing was sent."],
    );
    assert!(!said(&out).contains("_FAKE"));
}

// --- secrets beside variables ------------------------------------------------------------------

/// A GitHub that keeps names of secrets, and refuses to hold `STUCK`.
fn github() -> Fake {
    let secrets = Mutex::new(std::collections::BTreeSet::<String>::new());
    let variables = Mutex::new(Map::new());
    Fake::named("api.github.com", move |got| {
        let path = got.target.split('?').next().unwrap();
        let rest = path.strip_prefix("/repos/acme/api/environments/production/");
        let (mut secrets, mut variables) = (secrets.lock().unwrap(), variables.lock().unwrap());
        if got.target.contains("&page=2") {
            return ok(json!({ "secrets": [], "variables": [] }));
        }
        match (got.method.as_str(), rest.unwrap()) {
            ("GET", "secrets") => {
                let all: Vec<_> = secrets.iter().map(|name| json!({ "name": name })).collect();
                ok(json!({ "total_count": all.len(), "secrets": all }))
            }
            ("GET", "secrets/public-key") => {
                // The base point: a key whose secret half is 1.
                let key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                ok(json!({ "key": key, "key_id": "1" }))
            }
            ("GET", "variables") => {
                let all = variables.iter();
                let all: Vec<_> = all.map(|(k, v)| json!({ "name": k, "value": v })).collect();
                ok(json!({ "total_count": all.len(), "variables": all }))
            }
            ("PUT", "secrets/STUCK") => Answer(429, "vendor words".into()),
            ("PUT", secret) => {
                secrets.insert(secret.strip_prefix("secrets/").unwrap().into());
                Answer(201, "{}".into())
            }
            ("POST", "variables") => {
                let body: Value = serde_json::from_str(&got.body).unwrap();
                variables.insert(body["name"].as_str().unwrap().into(), body["value"].clone());
                Answer(201, "{}".into())
            }
            other => panic!("{other:?}"),
        }
    })
}

#[test]
fn a_secret_is_sealed_and_a_plain_key_goes_to_the_variables() {
    let schema = "# @penv=github-actions:acme/api\n\n# @type=string\nAPI_KEY=\n\n# @type=string @sensitive=false\nREGION=\n\n# @type=string @sensitive=false\nCALLBACK=\n";
    let values = format!("API_KEY={NEW_KEY}\nREGION=eu_FAKE\nCALLBACK=\"https://x/$API_KEY\"\n");
    let to = ["push", "--to", "github-actions:acme/api/production"];
    let fake = github();
    let place = |values: &str| {
        Place::new("github-actions:acme/api", &[("GITHUB_TOKEN", CREDENTIAL)])
            .through(&fake)
            .with(".env.schema", schema)
            .with(".env.production", values)
    };
    let out = place(&values).run(&[to[0], to[1], to[2], "--format", "text"]);
    exits(
        &out,
        0,
        &[
            "in secrets",
            "in variables",
            "stored 1 key",
            "sent 2 keys: GitHub Actions does not give a secret back",
        ],
    );
    clean(&fake, &said(&out));
    for got in writes(&fake) {
        assert!(!got.body.contains(NEW_KEY), "{} was sent open", got.target);
        // A plain key computed from a secret is a secret.
        let plain = got.target.ends_with("/variables");
        assert_eq!(plain, got.body.contains("eu_FAKE"), "{}", got.target);
    }
    assert_eq!(writes(&fake).len(), 3);

    let out = place("API_KEY=a_FAKE\nSTUCK=b_FAKE\nZ_LAST=c_FAKE\n").run(&to);
    exits(
        &out,
        1,
        &[
            "rate_limited",
            "Sent API_KEY. Refused STUCK. Not sent Z_LAST.",
        ],
    );
    clean(&fake, &said(&out));
}

/// `API_KEY` is a readable variable, and a secret too when `both`.
fn moving(both: bool, put: u16, after: u16) -> Fake {
    let sent = std::sync::atomic::AtomicBool::new(false);
    Fake::named("api.github.com", move |got| {
        use std::sync::atomic::Ordering::SeqCst;
        let path = got.target.split('?').next().unwrap();
        if got.method == "PUT" {
            sent.store(true, SeqCst);
            return Answer(put, "{}".into());
        }
        assert_eq!(got.method, "GET", "nothing is deleted");
        if path.ends_with("/public-key") {
            let key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
            return ok(json!({ "key": key, "key_id": "1" }));
        }
        if sent.load(SeqCst) && after != 200 {
            return Answer(after, "{}".into());
        }
        let first = !got.target.contains("page=2");
        if path.ends_with("/secrets") {
            let all: Vec<_> = (both && first)
                .then(|| json!({ "name": "API_KEY" }))
                .into_iter()
                .collect();
            return ok(json!({ "total_count": all.len(), "secrets": all }));
        }
        let all: Vec<_> = first
            .then(|| json!({ "name": "API_KEY", "value": KEY }))
            .into_iter()
            .collect();
        ok(json!({ "total_count": all.len(), "variables": all }))
    })
}

#[test]
fn a_move_that_did_not_end_says_what_is_left_and_what_to_do() {
    let to = ["push", "--to", "github-actions:acme/api/production"];
    let run = |fake: &Fake, more: &[&str]| {
        let place = Place::new("github-actions:acme/api", &[("GITHUB_TOKEN", CREDENTIAL)])
            .through(fake)
            .with(
                ".env.schema",
                "# @penv=github-actions:acme/api\n\n# @type=string\nAPI_KEY=\n",
            )
            .with(".env.production", &format!("API_KEY={NEW_KEY}\n"));
        let out = place.run(&[&to[..], more].concat());
        clean(fake, &said(&out));
        out
    };
    for (put, after) in [(201, 200), (201, 500)] {
        let fake = moving(true, put, after);
        let mut says = vec![
            "Still readable in variables: API_KEY.",
            "had this secret before",
            "Delete the variable API_KEY in GitHub Actions",
        ];
        if after == 200 {
            says.push("still has a readable copy");
        }
        exits(&run(&fake, &[]), 1, &says);
    }
    let fake = moving(true, 201, 200);
    let words = "a secret already, so the readable copy in variables stays";
    exits(&run(&fake, &["--dry-run"]), 0, &[words]);
    assert!(writes(&fake).is_empty());

    for after in [200, 500] {
        // Refused: the vendor's own reason and its fix, whatever the read after does.
        let out = run(&moving(false, 403, after), &[]);
        exits(
            &out,
            6,
            &["env_refused", "Refused API_KEY.", "Ask the user to check"],
        );
        assert!(!said(&out).contains("did not say"), "{}", said(&out));
        let out = run(&moving(false, 504, after), &[]);
        exits(&out, 1, &["unavailable", "Unknown API_KEY.", "did not say"]);
    }
}

/// `eu-production` here is `production` there, in the app `my-app-eu`.
#[test]
fn an_environment_that_clashes_is_let_through_by_its_name_in_the_config() {
    let app = "/v1/apps/my-app-eu-production/secrets";
    let fake = Fake::named("api.machines.dev", move |got| {
        assert_eq!(got.target.split('?').next().unwrap(), app, "{got:?}");
        match got.method.as_str() {
            "GET" => ok(json!({ "secrets": [] })),
            _ => ok(json!({})),
        }
    });
    let place = |project: &str| {
        Place::new(&format!("fly:{project}"), &[("FLY_API_TOKEN", CREDENTIAL)])
            .through(&fake)
            .with(".env.eu-production", &format!("API_KEY={NEW_KEY}\n"))
            .with(".env.production", &format!("API_KEY={NEW_KEY}\n"))
    };
    let push = ["push", "--env", "eu-production", "--dry-run"];
    let says = [
        "The environment of this address holds",
        "Give the environment a name without",
        "[providers.fly.environments]",
    ];
    exits(&place("my-app").run(&push), 3, &says);
    exits(&place("my-app-eu").run(&push), 3, &says);
    assert!(fake.requests().is_empty());

    let map = "[providers.fly.environments]\neu-production = \"production\"\n";
    let mapped = place("my-app-eu").with(".penv/config.toml", map);
    exits(&mapped.run(&push), 0, &["my-app-eu/production"]);
    assert!(!fake.requests().is_empty() && writes(&fake).is_empty());
    // The line penv gives a person to run names the vendor's own place.
    let out = mapped.run(&["push", "--env", "eu-production"]);
    unconfirmed(
        &out,
        "penv push --env eu-production --to fly:my-app-eu/production",
    );
    let read = mapped.run(&["run", "--env", "eu-production", "--", "true"]);
    assert!(
        !said(&read).contains("invalid_provider_input"),
        "{}",
        said(&read)
    );
}

// --- penv.cloud ----------------------------------------------------------------------------------

#[test]
fn penv_cloud_and_local_files_take_neither_flag() {
    for at in ["acme/api", "penv:acme/api"] {
        let place = Place::new(at, &[]).with(".env", "API_KEY=sk_local_FAKE\n");
        for (flag, words) in [
            (&["--to", "penv:acme/api/production"][..], "--to"),
            (&["--dry-run"], "--dry-run"),
        ] {
            for command in [&["push"][..], &["set", "API_KEY"], &["unset", "API_KEY"]] {
                let args: Vec<&str> = command.iter().chain(flag).copied().collect();
                exits(
                    &place.run(&args),
                    1,
                    &["unsupported", words, "names a vendor"],
                );
            }
        }
        assert!(place.read(".env").contains("sk_local_FAKE"));
    }
    let place = Place::new("acme/api", &[]).with(".env.schema", KEYS);
    exits(
        &place.run(&["unset", "API_KEY", "--dry-run"]),
        1,
        &["unsupported"],
    );
}
