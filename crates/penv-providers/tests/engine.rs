use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use penv_cloud::{Address, Fetched};
use penv_providers::{
    Ask, Fault, Folder, Host, Interpreter, Kind, NoPrograms, Request, Response, Spec, Transport,
    Unreachable,
};

/// Answers in order and repeats the last.
struct Canned {
    answers: Vec<(u16, String)>,
    urls: RefCell<Vec<String>>,
    headers: RefCell<Vec<Vec<(String, String)>>>,
}

impl Transport for Canned {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let mut urls = self.urls.borrow_mut();
        urls.push(request.url.clone());
        self.headers.borrow_mut().push(request.headers.clone());
        let last = self.answers.len() - 1;
        let (status, body) = &self.answers[(urls.len() - 1).min(last)];
        Ok(Response {
            status: *status,
            headers: Vec::new(),
            body: body.clone().into_bytes(),
        })
    }
}

fn canned(answers: &[(u16, &str)]) -> Rc<Canned> {
    Rc::new(Canned {
        answers: answers.iter().map(|(s, b)| (*s, b.to_string())).collect(),
        urls: RefCell::default(),
        headers: RefCell::default(),
    })
}

type Keys = Vec<(String, Option<String>)>;

fn read(
    slug: &str,
    env: &[(&str, &str)],
    at: (&str, &str, &str),
    transport: &Rc<Canned>,
) -> Result<Keys, Fault> {
    let folder = Folder::built_in(slug).unwrap();
    let spec = Spec::parse(slug, folder.file("provider.toml").unwrap()).unwrap();
    let env: BTreeMap<_, _> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let host = Host {
        url: None,
        env: Rc::new(env),
        withheld: false,
        transport: transport.clone(),
        programs: Rc::new(NoPrograms),
    };
    let at = Address::new(at.0, at.1, at.2);
    let ask = Ask {
        at: &at,
        environment: &at.environment,
        now: 0,
    };
    match Interpreter::new(spec, None, host).read(&ask)? {
        Fetched::Body { body, .. } => {
            Ok(body.keys.into_iter().map(|k| (k.name, k.value)).collect())
        }
        Fetched::NotModified => unreachable!(),
    }
}

const DOPPLER: &[(&str, &str)] = &[("DOPPLER_TOKEN", "tokenFAKE")];
const AT: (&str, &str, &str) = ("", "api", "production");

fn vault(addr: &str) -> Vec<(&str, &str)> {
    vec![("VAULT_TOKEN", "tokenFAKE"), ("VAULT_ADDR", addr)]
}

#[test]
fn scalars_become_text_and_a_number_that_would_change_is_refused() {
    let body = r#"{"data": {"data": {"A": 4000, "B": true, "D": null, "E": [1], "F": "", "not a key": "x"}}}"#;
    let keys = read(
        "vault",
        &vault("https://v.example"),
        ("kv", "api", "dev"),
        &canned(&[(200, body)]),
    );
    let text = |k: &str, v: Option<&str>| (k.to_string(), v.map(str::to_string));
    assert_eq!(
        keys.unwrap(),
        [
            text("A", Some("4000")),
            text("B", Some("true")),
            text("D", None),
            text("E", None),
            text("F", Some("")),
        ]
    );
    for number in ["123456789012345678901234567890", "1.10", "1e3"] {
        let body = format!(r#"{{"data": {{"data": {{"A": {number}}}}}}}"#);
        let fault = read(
            "vault",
            &vault("https://v.example"),
            ("kv", "api", "dev"),
            &canned(&[(200, &body)]),
        );
        assert_eq!(fault.unwrap_err().kind, Kind::InvalidResponse, "{number}");
    }
}

#[test]
fn an_empty_environment_is_no_keys_and_a_missing_list_is_a_fault() {
    let empty = canned(&[(200, r#"{"secrets": {}}"#)]);
    assert_eq!(read("doppler", DOPPLER, AT, &empty).unwrap(), []);
    let other = canned(&[(200, r#"{"items": {}}"#)]);
    let fault = read("doppler", DOPPLER, AT, &other).unwrap_err();
    assert_eq!(fault.kind, Kind::InvalidResponse);
    assert_eq!(fault.field.as_deref(), Some("Read.0.VariablesAt"));
}

#[test]
fn an_address_cannot_leave_its_place_in_the_request() {
    for project in [
        "..",
        "a/../b",
        "a..b",
        "a//b",
        "a&config=x",
        "a\"b",
        "-rf",
        "a%2Fb",
        "a\nb",
        "",
    ] {
        let transport = canned(&[(200, "{}")]);
        let fault = read("doppler", DOPPLER, ("", project, "dev"), &transport).unwrap_err();
        assert_eq!(fault.kind, Kind::Invalid, "{project:?}");
        assert!(transport.urls.borrow().is_empty());
    }
    let transport = canned(&[(200, r#"{"secrets": {}}"#)]);
    read("doppler", DOPPLER, ("", "a b/c", "dev"), &transport).unwrap();
    assert!(transport.urls.borrow()[0].contains("project=a%20b%2Fc&config=dev"));
}

#[test]
fn an_id_the_vendor_sends_is_encoded_before_it_joins_a_path() {
    let env = [
        ("OP_CONNECT_TOKEN", "tokenFAKE"),
        ("OP_CONNECT_HOST", "https://op.example"),
    ];
    let at = ("acme", "api", "production");
    let transport = canned(&[(200, r#"[{"id": "../x?y"}]"#), (200, "[]")]);
    assert_eq!(
        read("onepassword", &env, at, &transport).unwrap_err().kind,
        Kind::NotFound
    );
    assert!(
        transport.urls.borrow()[1].starts_with("https://op.example/v1/vaults/..%2Fx%3Fy/items?")
    );
    let dots = canned(&[(200, r#"[{"id": ".."}]"#)]);
    assert_eq!(
        read("onepassword", &env, at, &dots).unwrap_err().kind,
        Kind::InvalidResponse
    );
    let two = canned(&[(200, r#"[{"id": "a"}, {"id": "b"}]"#)]);
    assert_eq!(
        read("onepassword", &env, at, &two).unwrap_err().kind,
        Kind::InvalidResponse
    );
    assert_eq!(two.urls.borrow().len(), 1);
}

#[test]
fn a_credential_goes_over_https_or_loopback() {
    let good = r#"{"data": {"data": {}}}"#;
    for (addr, ok) in [
        ("https://v.example/", true),
        ("http://127.0.0.1:8200", true),
        ("http://v.example", false),
        ("https://u:p@v.example", false),
        ("https://v.example?x=", false),
        ("https://v.example#", false),
        ("v.example", false),
    ] {
        let transport = canned(&[(200, good)]);
        let result = read("vault", &vault(addr), ("kv", "api", "dev"), &transport);
        assert_eq!(result.is_ok(), ok, "{addr}");
        assert_eq!(transport.urls.borrow().len(), usize::from(ok));
        if let Err(fault) = result {
            assert!(!format!("{fault:?}").contains("u:p"));
        }
    }
}

#[test]
fn a_region_is_one_label_and_reaches_no_other_host() {
    for region in ["evil.example/", "x.evil", "a b", "-x", "US"] {
        let env = [
            ("AWS_ACCESS_KEY_ID", "AKIAFAKE"),
            ("AWS_SECRET_ACCESS_KEY", "secretFAKE"),
            ("AWS_REGION", region),
        ];
        let transport = canned(&[(200, "{}")]);
        let fault = read("aws-sm", &env, ("acme", "api", "dev"), &transport).unwrap_err();
        assert_eq!(fault.kind, Kind::Invalid, "{region}");
        assert!(transport.urls.borrow().is_empty());
    }
}

#[test]
fn an_optional_header_is_left_out_and_a_broken_token_is_named_not_shown() {
    let transport = canned(&[(200, r#"{"data": {"data": {}}}"#)]);
    read(
        "vault",
        &vault("https://v.example"),
        ("kv", "api", "dev"),
        &transport,
    )
    .unwrap();
    let names: Vec<_> = transport.headers.borrow()[0]
        .iter()
        .map(|(n, _)| n.clone())
        .collect();
    assert_eq!(names, ["X-Vault-Token"]);

    let transport = canned(&[(200, "{}")]);
    let fault = read(
        "doppler",
        &[("DOPPLER_TOKEN", "tokenFAKE\r\nX: y")],
        AT,
        &transport,
    );
    let fault = fault.unwrap_err();
    assert_eq!(fault.kind, Kind::Invalid);
    assert!(!format!("{fault:?}").contains("tokenFAKE"));
}

#[test]
fn an_address_that_needs_an_org_says_so() {
    let transport = canned(&[(200, "{}")]);
    let fault = read("vault", &vault("https://v.example"), AT, &transport).unwrap_err();
    assert!(
        fault
            .words
            .unwrap()
            .fix
            .contains("@penv=vault:<org>/<project>")
    );
}

#[test]
fn a_next_page_that_repeats_and_two_rows_for_one_key_end_the_read() {
    let env = [
        ("AWS_ACCESS_KEY_ID", "AKIAFAKE"),
        ("AWS_SECRET_ACCESS_KEY", "secretFAKE"),
        ("AWS_REGION", "eu-west-1"),
    ];
    let at = ("acme", "api", "dev");
    let page = canned(&[(200, r#"{"SecretValues": [], "NextToken": "same"}"#)]);
    assert_eq!(
        read("aws-sm", &env, at, &page).unwrap_err().kind,
        Kind::InvalidResponse
    );
    assert_eq!(page.urls.borrow().len(), 2);
    assert_eq!(
        page.urls.borrow()[0],
        "https://secretsmanager.eu-west-1.amazonaws.com/"
    );

    let twice = r#"{"SecretValues": [{"Name": "acme/api/dev/A", "SecretString": "x"}, {"Name": "acme/api/dev", "SecretString": "{\"A\": \"y\"}"}]}"#;
    assert_eq!(
        read("aws-sm", &env, at, &canned(&[(200, twice)]))
            .unwrap_err()
            .kind,
        Kind::InvalidResponse
    );
}

#[test]
fn a_kind_sets_the_exit_code() {
    for (status, kind, exit) in [
        (401, Kind::Auth, 2),
        (403, Kind::Denied, 6),
        (404, Kind::NotFound, 1),
        (429, Kind::RateLimited, 1),
        (500, Kind::Unavailable, 1),
        (302, Kind::InvalidResponse, 1),
        (418, Kind::InvalidResponse, 1),
    ] {
        let fault = read("doppler", DOPPLER, AT, &canned(&[(status, "vendorTEXT")])).unwrap_err();
        assert_eq!((fault.kind, fault.kind.exit()), (kind, exit));
        assert!(!format!("{fault:?}").contains("vendorTEXT"));
    }
}
