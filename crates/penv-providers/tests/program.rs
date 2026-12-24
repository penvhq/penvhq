//! `Run`, over a machine that starts nothing.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use penv_cloud::{Address, Fetched};
use penv_providers::conformance::run_with;
use penv_providers::{
    Ask, Fault, Finished, Folder, Host, Interpreter, Kind, MAX_BODY, NoPrograms, NotStarted,
    Program, Programs, Request, Response, Spec, Transport, Unreachable, Words,
};

const SPEC: &str = r#"Title = "Acme CLI"

[Credential]
token = "ACME_TOKEN"

[Setting]
region = { Env = "ACME_REGION", Optional = true }

[Errors]
44 = "not_found"

[[Read]]
Run = ["acme", "get", "{{ project }}", "--env={{ environment }}"]
VariablesAt = "/*"
"#;

struct Silent;

impl Transport for Silent {
    fn send(&self, _: &Request) -> Result<Response, Unreachable> {
        panic!("a provider with Run sends no request")
    }
}

struct Machine {
    answer: Result<Finished, NotStarted>,
    asked: RefCell<Vec<Program>>,
}

impl Programs for Machine {
    fn run(&self, program: &Program) -> Result<Finished, NotStarted> {
        self.asked.borrow_mut().push(program.clone());
        self.answer.clone()
    }
}

fn wrote(code: Option<i32>, stdout: &[u8]) -> Result<Finished, NotStarted> {
    Ok(Finished {
        code,
        stdout: stdout.to_vec(),
        cut: false,
    })
}

fn host(programs: Rc<dyn Programs>, env: &[(&str, &str)]) -> Host {
    let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string()));
    Host {
        url: None,
        env: Rc::new(env.collect::<BTreeMap<_, _>>()),
        withheld: false,
        transport: Rc::new(Silent),
        programs,
    }
}

const ENV: &[(&str, &str)] = &[("ACME_TOKEN", "tokenFAKE"), ("OTHER", "x")];

fn read(
    spec: &str,
    answer: Result<Finished, NotStarted>,
    env: &[(&str, &str)],
    (project, environment): (&str, &str),
) -> (Result<Fetched, Fault>, Vec<Program>) {
    let machine = Rc::new(Machine {
        answer,
        asked: RefCell::default(),
    });
    let spec = Spec::parse("acme-cli", spec).unwrap();
    let provider = Interpreter::new(spec, None, host(machine.clone(), env));
    let at = Address::new("", project, environment);
    let ask = Ask {
        at: &at,
        environment,
        now: 0,
    };
    let read = provider.read(&ask);
    (read, machine.asked.take())
}

const AT: (&str, &str) = ("api", "production");

fn stops(answer: Result<Finished, NotStarted>) -> (Kind, Words) {
    let fault = read(SPEC, answer, ENV, AT).0.unwrap_err();
    (fault.kind, *fault.words.unwrap())
}

#[test]
fn a_program_gets_its_arguments_and_only_the_declared_variables() {
    let (read, asked) = read(SPEC, wrote(Some(0), br#"{"KEY": "valueFAKE"}"#), ENV, AT);
    let Fetched::Body { body, .. } = read.unwrap() else {
        panic!("no body");
    };
    assert_eq!(body.keys[0].name, "KEY");
    assert_eq!(body.keys[0].value.as_deref(), Some("valueFAKE"));
    let [program] = asked.as_slice() else {
        panic!("started {} times", asked.len());
    };
    assert_eq!(program.provider, "acme-cli");
    assert_eq!(program.name, "acme");
    assert_eq!(program.args, ["get", "api", "--env=production"]);
    let env = [("ACME_TOKEN".to_string(), "tokenFAKE".to_string())];
    assert_eq!(program.env, env);
}

#[test]
fn an_exit_code_is_what_errors_says_or_a_failed_program() {
    assert_eq!(stops(wrote(Some(44), b"")).0, Kind::NotFound);
    let (kind, words) = stops(wrote(Some(1), b"vendorTextFAKE"));
    assert_eq!((kind, words.code), (Kind::ProgramFailed, "program_failed"));
    assert_eq!(words.message, "acme ended with exit code 1.");
    assert!(!format!("{words:?}").contains("vendorText"));
    assert_eq!(stops(wrote(None, b"{}")).0, Kind::Unavailable);
}

#[test]
fn output_that_is_too_long_or_cut_or_no_json_is_refused() {
    let long = format!("{{\"KEY\": \"{}\"}}", "a".repeat(MAX_BODY));
    let cut = Finished {
        code: Some(0),
        stdout: b"{}".to_vec(),
        cut: true,
    };
    for answer in [
        wrote(Some(0), long.as_bytes()),
        Ok(cut),
        wrote(Some(0), b"no"),
    ] {
        let (kind, words) = stops(answer);
        assert_eq!(kind, Kind::InvalidResponse, "{words:?}");
    }
}

#[test]
fn a_program_that_does_not_start_says_why_in_its_own_words() {
    let why = Words {
        code: "program_changed",
        message: "It is another file.".into(),
        fix: "Ask.".into(),
    };
    let (kind, words) = stops(Err(NotStarted(why.clone())));
    assert_eq!((kind, kind.exit(), words), (Kind::Invalid, 3, why));

    let spec = Spec::parse("acme-cli", SPEC).unwrap();
    let provider = Interpreter::new(spec, None, host(Rc::new(NoPrograms), ENV));
    let at = Address::new("", "api", "production");
    let ask = Ask {
        at: &at,
        environment: "production",
        now: 0,
    };
    let fault = provider.read(&ask).unwrap_err();
    assert_eq!(fault.words.unwrap().code, "unsupported");
}

#[test]
fn an_argument_is_never_empty_or_a_flag() {
    for at in [
        ("", "production"),
        ("--vault", "production"),
        ("api/-x", "production"),
        ("api", ""),
        ("api", "-"),
    ] {
        let (read, asked) = read(SPEC, wrote(Some(0), b"{}"), ENV, at);
        assert_eq!(read.unwrap_err().kind, Kind::Invalid, "{at:?}");
        assert!(asked.is_empty(), "{at:?}");
    }
    let spec = SPEC.replace("\"get\", ", "\"get\", \"{{ region }}\", ");
    let spec = spec.replace(", Optional = true", "");
    for region in ["", "--all"] {
        let env = [ENV, &[("ACME_REGION", region)]].concat();
        let (read, asked) = read(&spec, wrote(Some(0), b"{}"), &env, AT);
        assert_eq!(read.unwrap_err().kind, Kind::Invalid, "{region:?}");
        assert!(asked.is_empty(), "{region:?}");
    }
}

#[test]
fn a_credential_in_an_argument_does_not_load() {
    let spec = SPEC.replace("\"get\"", "\"--token={{ token }}\"");
    assert!(Spec::parse("acme-cli", &spec).is_err());
}

#[test]
fn a_person_can_read_what_a_file_starts() {
    let starts = Spec::parse("acme-cli", SPEC).unwrap().starts().unwrap();
    assert_eq!(starts.name, "acme");
    assert_eq!(starts.args, ["get", "<project>", "--env=<environment>"]);
    assert_eq!(starts.gets, ["ACME_TOKEN", "ACME_REGION"]);
}

/// The codes of a built-in folder with one edit to one of its files.
fn codes(slug: &str, path: &str, from: &str, to: &str) -> Vec<&'static str> {
    let mut folder = Folder::built_in(slug).unwrap();
    let (_, text) = folder.files.iter_mut().find(|(p, _)| p == path).unwrap();
    assert!(text.contains(from), "{path} has no {from}");
    *text = text.replacen(from, to, 1);
    let report = run_with(&folder, 7);
    assert!(!report.ok, "{path}: {from}");
    report.diagnostics.iter().map(|d| d.code).collect()
}

#[test]
fn a_case_that_differs_from_the_file_is_reported() {
    let read = "cases/read.toml";
    for (path, from, to, code) in [
        ("provider.toml", "\"--reveal\", ", "", "request_mismatch"),
        (
            read,
            "OP_SERVICE_ACCOUNT_TOKEN =",
            "OTHER =",
            "request_mismatch",
        ),
        (read, "Exit = 0", "Exit = 1", "outcome_mismatch"),
        (read, "Exit = 0", "Exit = 300", "field_invalid"),
        (read, "Exit = 0", "Status = 200", "unknown_field"),
        (read, "\"more\"}],", "\"more\"],", "case_invalid"),
        (
            read,
            "{{ fake.DATABASE_URL }}",
            "realFAKE",
            "fixture_literal_value",
        ),
        (
            "provider.toml",
            "ValueAt = \"/value\"",
            "ValueAt = \"/id\"",
            "value_missing",
        ),
        ("cases/refused.toml", "Exit = 1", "Exit = 0", "case_invalid"),
    ] {
        let found = codes("onepassword-cli", path, from, to);
        assert!(found.contains(&code), "{from} -> {to}: {found:?}");
    }
    let run = "Run = [\"bws\", \"secret\", \"list\", \"{{ environment }}\"";
    let found = codes(
        "bitwarden",
        "provider.toml",
        run,
        "Run = [\"bws\", \"secret\", \"list\"",
    );
    assert!(!found.is_empty());
}

#[test]
fn a_provider_with_a_program_has_its_own_required_cases() {
    for (slug, name) in [
        ("onepassword-cli", "read"),
        ("onepassword-cli", "refused"),
        ("bitwarden", "unknown_address"),
    ] {
        let mut folder = Folder::built_in(slug).unwrap();
        folder
            .files
            .retain(|(path, _)| *path != format!("cases/{name}.toml"));
        assert_eq!(run_with(&folder, 7).missing, [name], "{slug}");
    }
}
