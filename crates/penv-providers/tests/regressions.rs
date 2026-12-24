//! One test per way an earlier version returned less than everything, sent
//! something it should not, or passed a folder that proves nothing.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use penv_cloud::{Address, EnvBody, Fetched};
use penv_providers::conformance::{Report, run_with};
use penv_providers::{
    Ask, Fault, Folder, Host, Interpreter, Kind, NoPrograms, Request, Response, Spec, Transport,
    Unreachable,
};

const ACME: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"

[[Read]]
Request = "GET /secrets?project={{ project }}&env={{ environment }}"
VariablesAt = "/secrets/*"
NextPage = "none"
"#;
const ENV: &[(&str, &str)] = &[("ACME_TOKEN", "tokenFAKE")];
const AT: (&str, &str) = ("", "api");

/// Answers in order and repeats the last. `N` in one is the request's number.
struct Canned {
    answers: Vec<(u16, String)>,
    sent: RefCell<Vec<String>>,
}

impl Transport for Canned {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let mut sent = self.sent.borrow_mut();
        sent.push(request.url.clone());
        let (status, body) = &self.answers[(sent.len() - 1).min(self.answers.len() - 1)];
        Ok(Response {
            status: *status,
            headers: Vec::new(),
            body: body.replace("%N", &sent.len().to_string()).into_bytes(),
        })
    }
}

fn canned(answers: &[(u16, &str)]) -> Rc<Canned> {
    Rc::new(Canned {
        answers: answers.iter().map(|(s, b)| (*s, b.to_string())).collect(),
        sent: RefCell::default(),
    })
}

fn provider(toml: &str, url: Option<&str>, env: &[(&str, &str)], to: &Rc<Canned>) -> Interpreter {
    let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string()));
    let host = Host {
        url: url.map(str::to_string),
        env: Rc::new(env.collect::<BTreeMap<_, _>>()),
        withheld: false,
        transport: to.clone(),
        programs: Rc::new(NoPrograms),
    };
    Interpreter::new(Spec::parse("acme", toml).unwrap(), None, host)
}

fn read_as(provider: &Interpreter, at: (&str, &str)) -> Result<EnvBody, Fault> {
    let at = Address::new(at.0, at.1, "dev");
    let ask = Ask {
        at: &at,
        environment: "dev",
        now: 0,
    };
    match provider.read(&ask)? {
        Fetched::Body { body, .. } => Ok(body),
        Fetched::NotModified => unreachable!(),
    }
}

fn read(toml: &str, to: &Rc<Canned>) -> Result<EnvBody, Fault> {
    read_as(&provider(toml, None, ENV, to), AT)
}

fn values(body: EnvBody) -> Vec<(String, Option<String>)> {
    body.keys.into_iter().map(|k| (k.name, k.value)).collect()
}

fn some(key: &str, value: &str) -> (String, Option<String>) {
    (key.to_string(), Some(value.to_string()))
}

fn built_in(slug: &str) -> String {
    let folder = Folder::built_in(slug).unwrap();
    folder.file("provider.toml").unwrap().to_string()
}

const AWS: &[(&str, &str)] = &[
    ("AWS_ACCESS_KEY_ID", "AKIAFAKE"),
    ("AWS_SECRET_ACCESS_KEY", "secretFAKE"),
    ("AWS_REGION", "eu-west-1"),
];

fn aws(env: &[(&str, &str)], url: Option<&str>, to: &Rc<Canned>) -> Result<EnvBody, Fault> {
    read_as(
        &provider(&built_in("aws-sm"), url, env, to),
        ("acme", "api"),
    )
}

fn message(fault: &Fault) -> String {
    let words = fault.words.as_ref().unwrap();
    format!("{} {}", words.message, words.fix)
}

/// The codes and messages of a definition that does not load.
fn refused(toml: &str) -> Vec<(&'static str, String)> {
    let found = Spec::parse("acme", toml).unwrap_err();
    found.into_iter().map(|d| (d.code, d.message)).collect()
}

/// A folder made of a definition and the cases every folder has.
fn folder(toml: &str, cases: &[(&str, String)]) -> Folder {
    let mut files = vec![("provider.toml".to_string(), toml.to_string())];
    for (name, text) in cases {
        files.push((format!("cases/{name}.toml"), text.clone()));
    }
    let slug = "acme".to_string();
    Folder { slug, files }
}

fn case(exchanges: &[(&str, u16, &str)], expect: &str) -> String {
    let mut out = "Source = \"assumed\"\n".to_string();
    for (request, status, response) in exchanges {
        out += &format!(
            "\n[[Exchange]]\nRequest = \"{request}\"\nHeaders = {{ authorization = \"Bearer {{{{ fake.token }}}}\" }}\nStatus = {status}\nResponse = '''{response}'''\n"
        );
    }
    format!("{out}\n[Expect]\n{expect}\n")
}

const LIST: &str = "GET /secrets?project=api&env=production";

fn refusals(request: &str) -> Vec<(&'static str, String)> {
    [
        ("auth_refused", 401, "auth"),
        ("env_refused", 403, "denied"),
        ("unknown_address", 404, "not_found"),
    ]
    .map(|(name, status, outcome)| {
        let expect = format!("Outcome = \"{outcome}\"");
        (name, case(&[(request, status, "{}")], &expect))
    })
    .into()
}

fn replay(toml: &str, request: &str, cases: &[(&'static str, String)]) -> Report {
    let mut all = refusals(request);
    all.extend_from_slice(cases);
    run_with(&folder(toml, &all), 7)
}

/// The report of a definition whose `read` case is this one.
fn replayed(toml: &str, response: &str, expect: &str) -> Report {
    let read = case(&[(LIST, 200, response)], expect);
    replay(toml, LIST, &[("read", read)])
}

fn has(report: &Report, code: &str, text: &str) {
    let mut found = report.diagnostics.iter();
    let hit = found.any(|d| d.code == code && d.message.contains(text));
    assert!(!report.ok && hit, "no {code} with {text} in {report:#?}");
}

#[test]
fn a_definition_that_ignores_the_address_does_not_load() {
    for part in ["project", "environment"] {
        let toml = ACME.replace(&format!("{{{{ {part} }}}}"), "fixed");
        let found = refused(&toml);
        assert!(found[0].1.contains(part), "{found:?}");
    }
    // A header that an unset setting leaves out does not count.
    let toml = ACME
        .replace("&env={{ environment }}", "")
        .replace(" }}\" }", " }}\", X-Env = \"{{ environment }}{{ ns }}\" }")
        .replace(
            "[[Read]]",
            "[Setting]\nns = { Env = \"NS\", Optional = true }\n\n[[Read]]",
        );
    assert!(refused(&toml)[0].1.contains("environment"));
}

#[test]
fn another_address_must_not_be_the_same_read() {
    let toml = ACME.replace("&env={{ environment }}", "").replace(
        "NextPage =",
        "NameMatch = \"{{ environment }}/{{ name }}\"\nJsonVariablesIn = \"shared\"\nNextPage =",
    );
    let list = "GET /secrets?project=api";
    let read = case(
        &[(
            list,
            200,
            r#"{"secrets": {"shared": "{\"A\": \"{{ fake.A | json }}\"}"}}"#,
        )],
        "Values = [\"A\"]",
    );
    has(
        &replay(&toml, list, &[("read", read)]),
        "address_ignored",
        "environment",
    );
}

#[test]
fn a_fake_the_read_leaves_behind_fails_the_case() {
    let response = r#"{"secrets": {"A": "{{ fake.A }}"}, "more": {"LOST": "{{ fake.LOST }}"}}"#;
    let report = replayed(ACME, response, "Values = [\"A\"]");
    has(&report, "case_invalid", "LOST");
    let report = replayed(
        ACME,
        &response.replace("fake.LOST", "decoy.LOST"),
        "Values = [\"A\"]",
    );
    assert!(report.ok, "{report:#?}");
}

#[test]
fn a_next_token_that_is_not_text_fails_the_read() {
    for token in ["1.5", "true", "{\"a\": 1}", "[\"x\"]"] {
        let page = format!(r#"{{"SecretValues": [], "NextToken": {token}}}"#);
        let fault = aws(AWS, None, &canned(&[(200, &page)])).unwrap_err();
        assert_eq!(fault.field.as_deref(), Some("Read.0.NextPage"), "{token}");
    }
    let row = r#"{"Name": "acme/api/dev/A", "SecretString": "x"}"#;
    for end in ["", r#", "NextToken": null"#, r#", "NextToken": """#] {
        let page = format!(r#"{{"SecretValues": [{row}]{end}}}"#);
        assert!(aws(AWS, None, &canned(&[(200, &page)])).is_ok());
    }
}

#[test]
fn a_partial_error_with_no_code_fails_the_read() {
    let values = r#""SecretValues": [{"Name": "acme/api/dev/A", "SecretString": "x"}]"#;
    for errors in [r#"[{"SecretId": "acme/api/dev/B"}]"#, r#""all of them""#] {
        let body = format!(r#"{{{values}, "Errors": {errors}}}"#);
        let fault = aws(AWS, None, &canned(&[(200, &body)])).unwrap_err();
        assert_eq!(fault.field.as_deref(), Some("Read.0.FailIfFound"));
        assert_eq!(fault.kind, Kind::InvalidResponse);
    }
    for errors in ["[]", "null"] {
        let body = format!(r#"{{{values}, "Errors": {errors}}}"#);
        assert!(aws(AWS, None, &canned(&[(200, &body)])).is_ok());
    }
}

#[test]
fn partial_wants_a_case_that_proves_it() {
    let mut folder = Folder::built_in("aws-sm").unwrap();
    folder
        .files
        .retain(|(path, _)| path != "cases/partial.toml");
    assert!(
        run_with(&folder, 7)
            .missing
            .iter()
            .any(|name| name == "partial")
    );
    // Pointing at a member the vendor does not send is found by that case.
    let mut folder = Folder::built_in("aws-sm").unwrap();
    for (path, text) in &mut folder.files {
        if path == "provider.toml" {
            *text = built_in("aws-sm").replace("/Errors/*/ErrorCode", "/Failures/*/Code");
        }
    }
    let report = run_with(&folder, 7);
    assert!(!report.ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.case.as_deref() == Some("partial"))
    );
}

#[test]
fn a_number_is_copied_exactly_or_refused() {
    let read = |n: &str| {
        read(
            ACME,
            &canned(&[(200, &format!(r#"{{"secrets": {{"A": {n}}}}}"#))]),
        )
    };
    for number in [
        "1.10",
        "3.14159265358979323846",
        "1e3",
        "-0",
        "12345678901234567890123",
    ] {
        assert_eq!(
            read(number).unwrap_err().kind,
            Kind::InvalidResponse,
            "{number}"
        );
    }
    for number in ["-7", "18446744073709551615"] {
        assert_eq!(values(read(number).unwrap()), [some("A", number)]);
    }
}

#[test]
fn an_org_the_provider_does_not_have_is_refused_before_a_request() {
    let to = canned(&[(200, r#"{"secrets": {}}"#)]);
    let fault = read_as(&provider(ACME, None, ENV, &to), ("other-company", "api")).unwrap_err();
    assert_eq!(fault.kind, Kind::Invalid);
    assert!(message(&fault).contains("@penv=acme:<project>"));
    assert!(to.sent.borrow().is_empty());
}

#[test]
fn only_200_is_a_full_answer() {
    for status in [201, 202, 204, 206] {
        let to = canned(&[(status, r#"{"secrets": {"A": "x"}}"#)]);
        let fault = read(ACME, &to).unwrap_err();
        assert_eq!(
            (fault.kind, fault.status),
            (Kind::InvalidResponse, Some(status))
        );
    }
}

#[test]
fn identity_covers_settings_the_url_and_the_definition() {
    let vault = built_in("vault");
    let env = |ns: &'static str, addr: &'static str| {
        [
            ("VAULT_TOKEN", "tokenFAKE"),
            ("VAULT_NAMESPACE", ns),
            ("VAULT_ADDR", addr),
        ]
    };
    let id = |toml: &str, url, env: &[(&str, &str)]| {
        let provider = provider(toml, url, env, &canned(&[(200, "{}")]));
        let id = provider.identity(&Address::new("kv", "api", "dev"));
        id.unwrap()
    };
    let first = id(&vault, None, &env("a", "https://v.example"));
    assert_eq!(first, id(&vault, None, &env("a", "https://v.example")));
    let edited = vault.replace("/data/data/*", "/data/other/*");
    for other in [
        id(&vault, None, &env("b", "https://v.example")),
        id(&vault, None, &env("", "https://v.example")),
        id(&vault, None, &env("a", "https://w.example")),
        id(
            &vault,
            Some("https://w.example"),
            &env("a", "https://v.example"),
        ),
        id(&edited, None, &env("a", "https://v.example")),
    ] {
        assert_ne!(first, other);
    }
}

#[test]
fn a_skipped_name_is_reported_and_a_case_must_say_so() {
    let body = r#"{"secrets": {"db-url": "x", "A": "y"}}"#;
    let body = read(ACME, &canned(&[(200, body)])).unwrap();
    assert_eq!(body.skipped, ["db-url"]);

    let response = r#"{"secrets": {"db-url": "{{ decoy.DB }}", "A": "{{ fake.A }}"}}"#;
    has(
        &replayed(ACME, response, "Values = [\"A\"]"),
        "value_unexpected",
        "db-url",
    );
    let report = replayed(ACME, response, "Values = [\"A\"]\nSkipped = [\"db-url\"]");
    assert!(report.ok, "{report:#?}");
    let report = replayed(
        ACME,
        response,
        "Values = [\"A\"]\nSkipped = [\"db-url\", \"x-y\"]",
    );
    has(&report, "value_missing", "x-y");
}

#[test]
fn no_header_carries_a_control_character() {
    for (name, value) in [
        ("AWS_SESSION_TOKEN", "sessionFAKE\r\nX-Evil: 1"),
        ("AWS_ACCESS_KEY_ID", "AKIAFAKE\n"),
        ("AWS_SECRET_ACCESS_KEY", "secretFAKE\n"),
    ] {
        let mut env = AWS.to_vec();
        env.retain(|(n, _)| *n != name);
        env.push((name, value));
        let to = canned(&[(200, "{}")]);
        let fault = aws(&env, None, &to).unwrap_err();
        assert_eq!(fault.kind, Kind::Invalid, "{name}");
        assert!(message(&fault).contains(name) && !message(&fault).contains("FAKE"));
        assert!(to.sent.borrow().is_empty());
    }
    let toml = ACME.replace("\"Bearer {{ token }}\"", "\"Bearer\\n{{ token }}\"");
    let to = canned(&[(200, "{}")]);
    assert_eq!(read(&toml, &to).unwrap_err().kind, Kind::Invalid);
    assert!(to.sent.borrow().is_empty());
}

#[test]
fn a_signer_checks_its_region_whatever_the_host() {
    for region in ["", "US East/x", "x.evil"] {
        let env = [AWS[0], AWS[1], ("AWS_REGION", region)];
        for url in [None, Some("https://vpce.example")] {
            let to = canned(&[(200, "{}")]);
            let fault = aws(&env, url, &to).unwrap_err();
            assert_eq!(fault.kind, Kind::Invalid, "{region}");
            assert!(to.sent.borrow().is_empty());
        }
    }
}

#[test]
fn a_header_or_a_variable_declared_twice_does_not_load() {
    let toml = ACME.replace("{ Auth", "{ authorization = \"Basic {{ token }}\", Auth");
    assert!(refused(&toml)[0].1.contains("twice"));
    let toml = ACME
        .replace("[[Read]]", "[Setting]\np = \"ACME_TOKEN\"\n\n[[Read]]")
        .replace("&env=", "&p={{ p }}&env=");
    let found = refused(&toml);
    assert!(
        found
            .iter()
            .any(|(_, m)| m.contains("both read ACME_TOKEN"))
    );
}

#[test]
fn a_long_literal_is_refused_and_never_shown() {
    let literal = "dp.pt.REALLOOKING0123456789";
    let toml = ACME.replace("{ Auth", &format!("{{ X-Auth = \"{literal}\", Auth"));
    let found = refused(&toml);
    assert_eq!(found[0].0, "fixture_literal_value");
    assert!(!format!("{found:?}").contains("REALLOOKING"));

    let response = format!(r#"{{"secrets": {{"A": "{{{{ fake.A }}}}"}}, "note": "{literal}"}}"#);
    let report = replayed(ACME, &response, "Values = [\"A\"]");
    has(&report, "fixture_literal_value", "Response");
    assert!(!format!("{report:?}").contains("REALLOOKING"));
}

#[test]
fn a_long_key_above_many_rows_is_held_once() {
    let toml = ACME.replace("/secrets/*", "/folders/*/*");
    let (key, rows) = ("k".repeat(1_000_000), vec!["0"; 200_000].join(","));
    let body = format!(r#"{{"folders": {{"{key}": [{rows}]}}}}"#);
    let body = read(&toml, &canned(&[(200, &body)])).unwrap();
    assert_eq!(body.skipped.len(), 200_000);
}

#[test]
fn an_answer_past_the_limit_is_refused() {
    let body = format!(
        r#"{{"secrets": {{"A": "{}"}}}}"#,
        "x".repeat(8 * 1024 * 1024)
    );
    let fault = read(ACME, &canned(&[(200, &body)])).unwrap_err();
    assert!(message(&fault).contains("larger than 8 MB"));
}

#[test]
fn too_many_pages_is_not_the_same_page_twice() {
    let page = r#"{"SecretValues": [], "NextToken": "page-%N"}"#;
    let to = canned(&[(200, page)]);
    let fault = aws(AWS, None, &to).unwrap_err();
    assert!(message(&fault).contains("more than 1000 pages"));
    assert_eq!(to.sent.borrow().len(), 1000);
    let same = canned(&[(200, r#"{"SecretValues": [], "NextToken": "same"}"#)]);
    assert!(message(&aws(AWS, None, &same).unwrap_err()).contains("twice"));
}

#[test]
fn a_response_carries_headers_and_shows_none() {
    let response = Response {
        status: 200,
        headers: vec![("Set-Cookie".into(), "sessionFAKE".into())],
        body: Vec::new(),
    };
    assert!(!format!("{response:?}").contains("sessionFAKE"));
}

// The grammar the attack and the authoring runs added.

#[test]
fn next_is_required_and_says_how() {
    let gone = refused(&ACME.replace("NextPage = \"none\"\n", ""));
    assert_eq!(gone[0].0, "field_missing");
    for next in [
        "\"/next/*\"",
        "\"next\"",
        "\"numbered\"",
        "{ token = \"/next\", query = \"page\" }",
        "1",
    ] {
        let toml = ACME.replace("\"none\"", next);
        assert!(!refused(&toml).is_empty(), "{next}");
    }
}

/// Lists, then reads one by one: the shape of a vendor with no batch read.
const EACH: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"

[[Read]]
Request = "GET /projects/{{ project }}/secrets?pageToken={{ next_page }}"
VariablesAt = "/secrets/*"
NameAt = "/name"
Capture = { id = "/id" }
NameMatch = "p/*/secrets/{{ environment }}_{{ name }}"
JsonVariablesIn = "p/1/secrets/{{ environment }}"
NextPage = "/page/next"

[[Read]]
Request = "GET /projects/{{ project }}/secrets/{{ id }}/latest:access"
ValueAt = "/payload/data"
DecodeValue = "base64"
"#;

#[test]
fn a_list_is_paged_by_query_and_read_one_by_one() {
    let to = canned(&[
        (
            200,
            r#"{"secrets": [{"name": "p/1/secrets/dev_A", "id": "i1"}, {"name": "p/1/secrets/prod_A"}], "page": {"next": "a b&c"}}"#,
        ),
        (
            200,
            r#"{"secrets": [{"name": "p/1/secrets/dev", "id": "i2"}, {"name": "p/1/secrets/dev_x-y"}]}"#,
        ),
        (200, r#"{"payload": {"data": "eDE="}}"#),
        (200, r#"{"payload": {"data": "eyJCIjoieDIifQ=="}}"#),
    ]);
    let body = read(EACH, &to).unwrap();
    assert_eq!(body.skipped, ["x-y"]);
    assert_eq!(values(body), [some("A", "x1"), some("B", "x2")]);
    let urls: Vec<_> = to
        .sent
        .borrow()
        .iter()
        .map(|url| url[24..].to_string())
        .collect();
    assert_eq!(
        urls,
        [
            "/projects/api/secrets",
            "/projects/api/secrets?pageToken=a%20b%26c",
            "/projects/api/secrets/i1/latest:access",
            "/projects/api/secrets/i2/latest:access",
        ]
    );
}

#[test]
fn a_folder_with_each_and_base64_is_proved_by_its_cases() {
    let list = "GET /projects/api/secrets";
    let one = r#"{"secrets": [{"name": "p/1/secrets/production", "id": "i1"}]}"#;
    let read = case(
        &[
            (list, 200, one),
            (
                "GET /projects/api/secrets/i1/latest:access",
                200,
                r#"{"payload": {"data": "{{ fake.A, fake.B | object | base64 }}"}}"#,
            ),
        ],
        "Values = [\"A\", \"B\"]",
    );
    let paged = case(
        &[
            (list, 200, r#"{"secrets": [], "page": {"next": "2"}}"#),
            (
                "GET /projects/api/secrets?pageToken=2",
                200,
                r#"{"secrets": [{"name": "p/1/secrets/production_C", "id": "i3"}]}"#,
            ),
            (
                "GET /projects/api/secrets/i3/latest:access",
                200,
                r#"{"payload": {"data": "{{ fake.C | base64 }}"}}"#,
            ),
        ],
        "Values = [\"C\"]",
    );
    let cases = [("read", read), ("paged", paged)];
    let report = replay(EACH, list, &cases);
    assert!(report.ok, "{report:#?}");
    assert_eq!((report.cases.passed, report.cases.failed), (5, 0));
    assert_eq!(report.checks.failed, 0);

    let raw = EACH.replace("DecodeValue = \"base64\"\n", "");
    has(&replay(&raw, list, &cases), "value_altered", "base64");
    let mut one_page = cases.clone();
    one_page[1].1 = one_page[0].1.clone();
    has(
        &replay(EACH, list, &one_page),
        "case_invalid",
        "second page",
    );
}

#[test]
fn each_reads_a_thousand_keys_and_no_more() {
    let rows = |n: usize| {
        let rows: Vec<_> = (0..n)
            .map(|i| format!(r#"{{"name": "p/1/secrets/dev_K{i}", "id": "i{i}"}}"#))
            .collect();
        format!(r#"{{"secrets": [{}]}}"#, rows.join(","))
    };
    let value = r#"{"payload": {"data": "eA=="}}"#;
    let to = canned(&[(200, &rows(1000)), (200, value)]);
    assert_eq!(read(EACH, &to).unwrap().keys.len(), 1000);
    let to = canned(&[(200, &rows(1001)), (200, value)]);
    assert!(message(&read(EACH, &to).unwrap_err()).contains("more than 1000 keys"));
    assert_eq!(to.sent.borrow().len(), 1);
}

#[test]
fn each_and_what_follows_it_take_only_their_own_fields() {
    for (from, to) in [
        ("{{ id }}", "x"),
        ("{{ id }}", "{{ name }}"),
        ("ValueAt = \"/payload/data\"\n", ""),
        (
            "ValueAt = \"/payload/data\"",
            "ValueAt = \"/payload/data\"\nVariablesAt = \"/a/*\"",
        ),
        (
            "ValueAt = \"/payload/data\"",
            "ValueAt = \"/payload/data\"\nNextPage = \"none\"",
        ),
        ("DecodeValue = \"base64\"", "DecodeValue = \"hex\""),
        (
            "NameAt = \"/name\"",
            "NameAt = \"/name\"\nValueAt = \"/value\"",
        ),
        (
            "JsonVariablesIn = \"p/1/secrets/{{ environment }}\"",
            "JsonVariablesIn = \"{{ name }}\"",
        ),
        ("NextPage = \"/page/next\"", ""),
    ] {
        assert!(EACH.contains(from), "{from}");
        assert!(!refused(&EACH.replace(from, to)).is_empty(), "{from} {to}");
    }
}

#[test]
fn a_value_that_is_not_base64_is_refused_and_not_shown() {
    for data in ["\"not*base64FAKE\"", "\"/w==\"", "7"] {
        let one = r#"{"secrets": [{"name": "p/1/secrets/dev_A", "id": "i1"}]}"#;
        let to = canned(&[
            (200, one),
            (200, &format!(r#"{{"payload": {{"data": {data}}}}}"#)),
        ]);
        let fault = read(EACH, &to).unwrap_err();
        assert_eq!(fault.field.as_deref(), Some("Read.1.DecodeValue"));
        assert!(!format!("{fault:?}").contains("base64FAKE"));
    }
}

#[test]
fn a_hidden_value_is_no_value() {
    let toml = ACME.replace(
        "NextPage =",
        "ValueAt = \"/v\"\nValueWithheldIf = { \"/h\" = true }\nNextPage =",
    );
    let body = r#"{"secrets": {"A": {"v": "<hidden>", "h": true}, "B": {"v": "x", "h": false}, "C": {"v": "y"}}}"#;
    let body = read(&toml, &canned(&[(200, body)])).unwrap();
    let withheld: Vec<_> = body.keys.iter().map(|key| key.redacted).collect();
    assert_eq!(withheld, [true, false, false]);
    assert_eq!(
        values(body),
        [("A".to_string(), None), some("B", "x"), some("C", "y")]
    );
    let odd = r#"{"secrets": {"A": {"v": "x", "h": "true"}}}"#;
    let fault = read(&toml, &canned(&[(200, odd)])).unwrap_err();
    assert_eq!(fault.field.as_deref(), Some("Read.0.ValueWithheldIf"));
}

#[test]
fn a_default_is_used_until_the_variable_is_set() {
    let toml = ACME.replace("https://api.acme.example", "{{ host }}").replace(
        "[[Read]]",
        "[Setting]\nhost = { Env = \"ACME_HOST\", Default = \"https://us.acme.example\" }\n\n[[Read]]",
    );
    let to = canned(&[(200, r#"{"secrets": {}}"#)]);
    read(&toml, &to).unwrap();
    let env = [ENV[0], ("ACME_HOST", "https://eu.acme.example")];
    read_as(&provider(&toml, None, &env, &to), AT).unwrap();
    let sent = to.sent.borrow();
    assert!(sent[0].starts_with("https://us.acme.example/secrets?"));
    assert!(sent[1].starts_with("https://eu.acme.example/secrets?"));

    let bad = [
        "http://us.acme.example",
        "https://u@x.example",
        "https://x?y",
    ];
    for url in bad {
        assert!(
            !refused(&toml.replace("https://us.acme.example", url)).is_empty(),
            "{url}"
        );
    }
    let label = toml.replace("{{ host }}", "https://{{ host }}.acme.example");
    assert!(!refused(&label).is_empty());
    let optional = toml.replace("Default =", "Optional = true, Default =");
    assert!(!refused(&optional).is_empty());
}

#[test]
fn a_wrong_outcome_says_the_case_may_be_wrong_and_a_placeholder_is_named() {
    let mut cases = refusals(LIST);
    cases[0].1 = cases[0].1.replace("401", "403");
    let read = case(
        &[(LIST, 200, r#"{"secrets": {"A": "{{ fake.A }}"}}"#)],
        "Values = [\"A\"]",
    );
    cases.push(("read", read.clone()));
    let report = run_with(&folder(ACME, &cases), 7);
    has(&report, "outcome_mismatch", "Wanted auth, got denied");
    assert!(report.diagnostics[0].fix.contains("the case is wrong"));
    let report = replay(ACME, LIST, &[("read", read.replace("fake.A ", "real.A "))]);
    has(&report, "unknown_name", "{{ real.A }}");
    let bad = case(&[(LIST, 200, "[]")], "Outcome = \"invalid_response\"");
    let report = replay(ACME, LIST, &[("read", read), ("odd", bad)]);
    assert!(report.ok, "{report:#?}");
}

#[test]
fn one_string_field_can_hold_every_key() {
    let toml = ACME.replace("\"/secrets/*\"", "\"/*\"\nJsonVariablesIn = \"data\"");
    let body = r#"{"id": "7", "data": "{\"A\": \"x\"}"}"#;
    assert_eq!(
        values(read(&toml, &canned(&[(200, body)])).unwrap()),
        [some("A", "x")]
    );
}
