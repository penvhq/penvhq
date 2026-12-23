//! What a read finds, store by store, over a vendor that answers by request.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use penv_cloud::Address;
use penv_providers::{
    Ask, Fault, Found, Held, Host, Interpreter, Kind, NoPrograms, Request, Response, Spec,
    Standing, StoreFound, Transport, Unreachable,
};

const HEAD: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"
"#;

/// `METHOD /path body` and its answer. What it does not know is a 404.
struct Vendor {
    answers: BTreeMap<String, String>,
    sent: RefCell<Vec<String>>,
    headers: RefCell<Vec<Vec<(String, String)>>>,
}

fn line(request: &Request) -> String {
    let path = request.url.strip_prefix("https://api.acme.example");
    let path = path.unwrap_or(&request.url);
    let body = request.body.as_deref().map(|body| format!(" {body}"));
    format!("{} {path}{}", request.method, body.unwrap_or_default())
}

impl Transport for Vendor {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let line = line(request);
        // `#2` answers the second time it is asked.
        let before = self.sent.borrow().iter().filter(|s| **s == line).count();
        let again = self.answers.get(&format!("{line} #{}", before + 1));
        let answer = again.or_else(|| self.answers.get(&line));
        self.sent.borrow_mut().push(line);
        self.headers.borrow_mut().push(request.headers.clone());
        Ok(Response {
            status: if answer.is_some() { 200 } else { 404 },
            headers: Vec::new(),
            body: answer.cloned().unwrap_or_default().into_bytes(),
        })
    }
}

fn vendor(answers: &[(&str, &str)]) -> Rc<Vendor> {
    let answers = answers.iter();
    Rc::new(Vendor {
        answers: answers
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        sent: RefCell::default(),
        headers: RefCell::default(),
    })
}

type At<'a> = (&'a str, &'a str, &'a str);
const AT: At = ("", "api", "production");

fn ask(
    toml: &str,
    name: Option<&str>,
    at: At,
    pushing: bool,
    to: &Rc<Vendor>,
) -> Result<Found, Fault> {
    let spec = Spec::parse("acme", &format!("{HEAD}{toml}")).unwrap_or_else(|d| panic!("{d:#?}"));
    let host = Host {
        url: None,
        env: Rc::new([("ACME_TOKEN".to_string(), "tokenFAKE".to_string())].into()),
        withheld: false,
        transport: to.clone(),
        programs: Rc::new(NoPrograms),
    };
    let at = Address::new(at.0, at.1, at.2);
    let ask = Ask {
        at: &at,
        environment: &at.environment,
        now: 0,
    };
    Interpreter::new(spec, name, host).found(&ask, pushing)
}

fn find(toml: &str, to: &Rc<Vendor>) -> Found {
    ask(toml, None, AT, false, to).unwrap_or_else(|f| panic!("{f:?} {:?}", to.sent))
}

/// `NAME=text`, `NAME withheld` or `NAME unset`, and `(joint)` or `(shared)`.
fn shown(store: &StoreFound) -> Vec<String> {
    let entries = store.entries.iter();
    entries
        .map(|entry| {
            let value = match &entry.value {
                Held::Text(text) => format!("={text}"),
                Held::Withheld => " withheld".into(),
                Held::Unset => " unset".into(),
                Held::Nested => " nested".into(),
            };
            let standing = match entry.standing {
                Standing::Own => "",
                Standing::Joint => " (joint)",
                Standing::Shared => " (shared)",
            };
            format!("{}{value}{standing}", entry.name)
        })
        .collect()
}

#[track_caller]
fn stops(found: Result<Found, Fault>, kind: Kind, says: &str) {
    let fault = found.expect_err("the read went through");
    let words = fault.words.expect("no words");
    assert_eq!(fault.kind, kind, "{}", words.message);
    assert!(words.message.contains(says), "{}", words.message);
}

/// Secrets hidden by the vendor, and variables beside them.
const GITHUB: &str = r#"
[[Store]]
Type = "secrets"

[[Store.Read]]
Request = "GET /{{ org }}/{{ project }}/{{ environment }}/secrets?page={{ next_page }}"
VariablesAt = "/secrets/*"
NameAt = "/name"
ValueAt = "withheld"
NextPage = "numbered"

[[Store]]
Type = "variables"

[[Store.Read]]
Request = "GET /{{ org }}/{{ project }}/{{ environment }}/variables?page={{ next_page }}"
VariablesAt = "/variables/*"
NameAt = "/name"
ValueAt = "/value"
NextPage = "numbered"
"#;

const NO_SECRETS: (&str, &str) = ("GET /acme/api/production/secrets", r#"{"secrets":[]}"#);

#[test]
fn a_numbered_list_is_read_to_its_end_and_then_once_more() {
    // The first page is asked for without a number.
    let page = |n: usize| match n {
        1 => "GET /acme/api/production/variables".to_string(),
        n => format!("GET /acme/api/production/variables?page={n}"),
    };
    let row = |n: usize| format!(r#"{{"variables":[{{"name":"KEY_{n}","value":"fake{n}"}}]}}"#);
    let empty = r#"{"variables":[]}"#.to_string();
    let at = ("acme", "api", "production");
    let read = |answers: &[(String, String)]| {
        let mut all: Vec<(&str, &str)> = answers.iter().map(|(k, v)| (&**k, &**v)).collect();
        all.push(NO_SECRETS);
        let to = vendor(&all);
        (ask(GITHUB, None, at, false, &to), to)
    };

    let (found, to) = read(&[
        (page(1), row(1)),
        (page(2), row(2)),
        (page(3), empty.clone()),
    ]);
    assert_eq!(
        shown(&found.unwrap().stores[1]),
        ["KEY_1=fake1", "KEY_2=fake2"]
    );
    let list: Vec<_> = (to.sent.borrow().iter())
        .filter(|s| s.contains("variables"))
        .cloned()
        .collect();
    assert_eq!(list, [1, 2, 3, 1, 2, 3].map(page));

    // One page and an empty list prove themselves the same way.
    let (found, _) = read(&[(page(1), row(1)), (page(2), empty.clone())]);
    assert_eq!(shown(&found.unwrap().stores[1]), ["KEY_1=fake1"]);

    // A key moved over a page border while the pages were read.
    let (found, _) = read(&[
        (page(1), row(1)),
        (format!("{} #2", page(1)), row(3)),
        (page(2), row(2)),
        (page(3), empty.clone()),
    ]);
    stops(found, Kind::InvalidResponse, "changed");

    // A vendor that ignores the page number answers the first page for ever.
    let (found, _) = read(&[(page(1), row(1)), (page(2), row(1)), (page(3), row(1))]);
    stops(found, Kind::InvalidResponse, "same");
}

#[test]
fn secrets_are_listed_as_withheld_and_win_over_a_variable_of_the_same_name() {
    let to = vendor(&[
        (
            "GET /acme/api/production/secrets",
            r#"{"secrets":[{"name":"API_KEY"},{"name":"BOTH"}]}"#,
        ),
        (
            "GET /acme/api/production/secrets?page=2",
            r#"{"secrets":[]}"#,
        ),
        (
            "GET /acme/api/production/variables",
            r#"{"variables":[{"name":"BOTH","value":"fakeOld"},{"name":"REGION","value":"eu"},{"name":"bad key","value":"x"}]}"#,
        ),
        (
            "GET /acme/api/production/variables?page=2",
            r#"{"variables":[]}"#,
        ),
    ]);
    let found = ask(GITHUB, None, ("acme", "api", "production"), false, &to).unwrap();
    assert_eq!(
        shown(&found.stores[0]),
        ["API_KEY withheld", "BOTH withheld"]
    );
    assert_eq!(shown(&found.stores[1]), ["BOTH=fakeOld", "REGION=eu"]);
    assert_eq!(found.skipped(), ["bad key"]);
    let spec = Spec::parse("acme", &format!("{HEAD}{GITHUB}")).unwrap();
    let keys = found.keys(&spec);
    let keys: Vec<_> = (keys.iter())
        .map(|k| (k.name.as_str(), k.value.as_deref(), k.redacted))
        .collect();
    assert_eq!(
        keys,
        [
            ("API_KEY", None, true),
            ("BOTH", None, true),
            ("REGION", Some("eu"), false)
        ]
    );
}

/// One list that holds both kinds, and a product beside it.
const WORKERS: &str = r#"
[[Store]]
Name = "workers"
Type = "secrets"

[[Store.Read]]
Request = "GET /accounts?name={{ org }}"
Capture = { account_id = "/result/0/id" }

[[Store.Read]]
Request = "GET /{{ account_id }}/{{ project }}/{{ environment }}/settings"
VariablesAt = "/result/bindings/*"
NameAt = "/name"
KeepIf = { "/type" = "secret_text" }
ValueAt = "withheld"
NextPage = "none"

[[Store]]
Name = "workers"
Type = "variables"

[[Store.Read]]
Request = "GET /accounts?name={{ org }}"
Capture = { account_id = "/result/0/id" }

[[Store.Read]]
Request = "GET /{{ account_id }}/{{ project }}/{{ environment }}/settings"
VariablesAt = "/result/bindings/*"
NameAt = "/name"
KeepIf = { "/type" = "plain_text" }
ValueAt = "/text"
NextPage = "none"

[[Store]]
Name = "pages"
Type = "variables"

[[Store.Read]]
Request = "GET /accounts?name={{ org }}"
Capture = { account_id = "/result/0/id" }

[[Store.Read]]
Request = "GET /{{ account_id }}/pages/{{ project }}/{{ environment }}"
VariablesAt = "/env/*"
ValueAt = "/value"
NextPage = "none"
"#;

#[test]
fn stores_with_one_request_send_it_once_and_know_each_others_names() {
    let account = ("GET /accounts?name=acme", r#"{"result":[{"id":"ac1"}]}"#);
    let to = vendor(&[
        account,
        (
            "GET /ac1/api/production/settings",
            r#"{"result":{"bindings":[
                {"name":"KEY","type":"secret_text"},
                {"name":"MODE","type":"plain_text","text":"on"},
                {"name":"BUCKET","type":"r2_bucket"}]}}"#,
        ),
    ]);
    let at = ("acme", "api", "production");
    let found = ask(WORKERS, Some("workers"), at, false, &to).unwrap();
    assert_eq!(shown(&found.stores[0]), ["KEY withheld"]);
    assert_eq!(shown(&found.stores[1]), ["MODE=on"]);
    // A binding of another kind has the name, so no variable may take it.
    for store in &found.stores {
        assert_eq!(store.taken, BTreeSet::from(["BUCKET".to_string()]));
        assert_eq!(store.names["account_id"], "ac1");
    }
    assert_eq!(
        *to.sent.borrow(),
        [
            "GET /accounts?name=acme",
            "GET /ac1/api/production/settings"
        ]
    );

    // The other product is another folder.name: its stores and no more.
    let to = vendor(&[
        account,
        (
            "GET /ac1/pages/api/production",
            r#"{"env":{"MODE":{"value":"off"}}}"#,
        ),
    ]);
    let found = ask(WORKERS, Some("pages"), at, false, &to).unwrap();
    assert_eq!(shown(&found.stores[0]), ["MODE=off"]);
    assert_eq!(found.stores.len(), 1);
    let to = vendor(&[]);
    stops(
        ask(WORKERS, None, at, false, &to),
        Kind::Invalid,
        "no store named",
    );
    assert!(to.sent.borrow().is_empty());
}

#[test]
fn a_vendor_that_says_one_name_twice_in_one_place_stops_the_read() {
    let account = ("GET /accounts?name=acme", r#"{"result":[{"id":"ac1"}]}"#);
    let to = vendor(&[
        account,
        (
            "GET /ac1/api/production/settings",
            r#"{"result":{"bindings":[
                {"name":"KEY","type":"secret_text"},{"name":"KEY","type":"plain_text","text":"on"}]}}"#,
        ),
    ]);
    let at = ("acme", "api", "production");
    stops(
        ask(WORKERS, Some("workers"), at, false, &to),
        Kind::InvalidResponse,
        "Two entries have the same key",
    );
}

/// A list of every environment's entries.
fn listed(keep: &str, more: &str) -> String {
    format!(
        r#"
[[Read]]
Request = "GET /{{{{ project }}}}/vars"
VariablesAt = "/*"
NameAt = "/key"
ValueAt = "/value"
Capture = {{ var_id = "/id" }}
KeepIf = {keep}
NextPage = "none"
{more}
"#
    )
}

fn rows(rows: &str) -> Rc<Vendor> {
    vendor(&[("GET /api/vars", rows)])
}

#[test]
fn keep_if_drops_the_rest_and_tells_a_shared_entry() {
    let keep = r#"{ "/target" = "{{ environment }}" }"#;
    let found = find(
        &listed(keep, ""),
        &rows(
            r#"[
            {"id":1,"key":"OWN","value":"a","target":"production"},
            {"id":2,"key":"OTHER","value":"b","target":"preview"},
            {"id":3,"key":"ALONE","value":"c","target":["production"]},
            {"id":4,"key":"SEVERAL","value":"d","target":["preview","production"]},
            {"id":5,"key":"LISTED","value":"e","target":["preview"]}]"#,
        ),
    );
    assert_eq!(
        shown(&found.stores[0]),
        ["OWN=a", "ALONE=c", "SEVERAL=d (joint)"]
    );
    // Another environment's entry leaves its name free here.
    assert!(found.stores[0].taken.is_empty());
    assert_eq!(found.stores[0].entry("OWN").unwrap().ids["var_id"], 1);

    let at = |rows_: &str| ask(&listed(keep, ""), None, AT, false, &rows(rows_));
    stops(
        at(r#"[{"id":1,"key":"A","value":"a"}]"#),
        Kind::InvalidResponse,
        "does not have the field KeepIf compares",
    );
    stops(
        at(r#"[{"id":1,"key":"A","value":"a","target":7}]"#),
        Kind::InvalidResponse,
        "another type",
    );
    stops(
        at(
            r#"[{"id":1,"key":"A","value":"a","target":"production"},{"id":2,"key":"A","value":"b","target":["production","x"]}]"#,
        ),
        Kind::InvalidResponse,
        "Two entries have the same key",
    );
}

#[test]
fn a_ranked_keep_if_takes_the_first_table_that_has_the_name() {
    let keep = r#"[{ "/scope" = "{{ environment }}" }, { "/scope" = "*" }]"#;
    let found = find(
        &listed(keep, ""),
        &rows(
            r#"[
            {"id":1,"key":"A","value":"all","scope":"*"},
            {"id":2,"key":"A","value":"mine","scope":"production"},
            {"id":3,"key":"B","value":"all","scope":"*"},
            {"id":4,"key":"C","value":"other","scope":"staging"},
            {"id":5,"key":"D","value":"mine","scope":"production"},
            {"id":6,"key":"E","value":"review","scope":"review/*"}]"#,
        ),
    );
    assert_eq!(
        shown(&found.stores[0]),
        ["A=mine", "B=all (shared)", "D=mine"]
    );
    assert_eq!(found.stores[0].entry("B").unwrap().ids["var_id"], 3);
    let at = |rows_: &str| ask(&listed(keep, ""), None, AT, false, &rows(rows_));
    // Two for one table is a tie, and one that loses anyway is not.
    let tie =
        r#"{"id":1,"key":"A","value":"x","scope":"*"},{"id":2,"key":"A","value":"y","scope":"*"}"#;
    stops(at(&format!("[{tie}]")), Kind::InvalidResponse, "same key");
    let own = r#"{"id":3,"key":"A","value":"mine","scope":"production"}"#;
    assert_eq!(
        shown(&at(&format!("[{tie},{own}]")).unwrap().stores[0]),
        ["A=mine"]
    );
    // A pattern that takes this environment in: penv does not rank patterns.
    for scope in ["prod*", "*tion", "p*d*n"] {
        stops(
            at(&format!(
                r#"[{{"id":1,"key":"A","value":"x","scope":"{scope}"}}]"#
            )),
            Kind::InvalidResponse,
            "pattern",
        );
    }
}

#[test]
fn a_pattern_counts_only_in_an_entry_for_this_place() {
    let keep = r#"[{ "/scope" = "{{ environment }}", "/app" = "{{ project }}" }, { "/scope" = "*", "/app" = "{{ project }}" }]"#;
    let at = |app: &str| {
        let own = r#"{"id":1,"key":"A","value":"mine","scope":"production","app":"api"}"#;
        let row = format!(r#"[{own},{{"id":2,"key":"B","value":"x","scope":"prod*"{app}}}]"#);
        ask(&listed(keep, ""), None, AT, false, &rows(&row))
    };
    let other = at(r#","app":"other""#).unwrap();
    assert_eq!(shown(&other.stores[0]), ["A=mine"]);
    // This one's, one that may be, and one that does not say.
    for (app, says) in [
        (r#","app":"api""#, "pattern"),
        (r#","app":"a*""#, "pattern"),
        ("", "does not have the field"),
    ] {
        stops(at(app), Kind::InvalidResponse, says);
    }
}

/// GitLab's shape: one list, two stores, a default for every environment.
const RANKED: &str = r#"
[[Store]]
Type = "secrets"

[[Store.Read]]
Request = "GET /{{ project }}/vars"
VariablesAt = "/*"
NameAt = "/key"
ValueAt = "/value"
KeepIf = [{ "/scope" = "{{ environment }}", "/masked" = true }, { "/scope" = "*", "/masked" = true }]
ValueWithheldIf = [{ "/hidden" = true }, { "/kind" = "sealed", "/masked" = true }]
NextPage = "none"

[[Store]]
Type = "variables"

[[Store.Read]]
Request = "GET /{{ project }}/vars"
VariablesAt = "/*"
NameAt = "/key"
ValueAt = "/value"
KeepIf = [{ "/scope" = "{{ environment }}", "/masked" = false }, { "/scope" = "*", "/masked" = false }]
NextPage = "none"
"#;

#[test]
fn the_choice_runs_over_all_stores_that_are_one_place() {
    let to = rows(
        r#"[
        {"key":"A","value":"allSecret","scope":"*","masked":true},
        {"key":"A","value":"minePlain","scope":"production","masked":false},
        {"key":"B","value":"allPlain","scope":"*","masked":false},
        {"key":"C","value":null,"scope":"*","masked":true,"hidden":true},
        {"key":"D","value":"x","scope":"production","masked":true,"kind":"sealed"},
        {"key":"E","value":"e","scope":"production","masked":true,"kind":"open"}]"#,
    );
    let found = find(RANKED, &to);
    assert_eq!(
        shown(&found.stores[0]),
        ["C withheld (shared)", "D withheld", "E=e"]
    );
    assert_eq!(
        shown(&found.stores[1]),
        ["A=minePlain", "B=allPlain (shared)"]
    );
    assert_eq!(to.sent.borrow().len(), 1);
}

#[test]
fn a_value_is_asked_for_with_the_ids_of_its_entry() {
    let toml = listed(
        r#"{ "/target" = "{{ environment }}" }"#,
        r#"ValueWithheldIf = { "/type" = "system" }

[[Read]]
Request = "POST /get/{{ name }}?project={{ project }}"
Body = { id = "{{ var_id }}" }
ValueAt = "/data/text"
Capture = { version = "/data/v" }"#,
    )
    .replacen("ValueAt = \"/value\"\n", "", 1)
    .replace("version =", "revision =");
    let to = vendor(&[
        (
            "GET /api/vars",
            r#"[
            {"id":"i1","key":"A","target":"production","type":"plain"},
            {"id":"i2","key":"HIDDEN","target":"production","type":"system"},
            {"id":"i3","key":"OTHER","target":"preview","type":"plain"},
            {"id":"i4","key":"bad key","target":"production","type":"plain"},
            {"id":"i5","key":"B","target":"production","type":"plain"}]"#,
        ),
        (
            r#"POST /get/A?project=api {"id":"i1"}"#,
            r#"{"data":{"text":"fakeA","v":4}}"#,
        ),
        (
            r#"POST /get/B?project=api {"id":"i5"}"#,
            r#"{"data":{"text":null,"v":2}}"#,
        ),
    ]);
    let found = find(&toml, &to);
    let store = &found.stores[0];
    assert_eq!(shown(store), ["A=fakeA", "HIDDEN withheld", "B unset"]);
    assert_eq!(store.skipped, ["bad key"]);
    // Neither the withheld nor the skipped one was asked for.
    assert_eq!(to.sent.borrow().len(), 3);
    let ids = &store.entry("A").unwrap().ids;
    assert_eq!(
        (&ids["var_id"], &ids["revision"]),
        (&"i1".into(), &4.into())
    );
    assert!(!format!("{found:?}").contains("fakeA"));
}

fn cursor(place: &str, next: &str) -> String {
    format!(
        r#"
[[Read]]
Request = "POST /{{{{ project }}}}/{{{{ environment }}}}"
Body = {{ size = 2{place} }}
VariablesAt = "/vars/*"
NextPage = "{next}"
"#
    )
}

#[test]
fn a_next_page_goes_where_the_request_puts_it() {
    let first = r#"POST /api/production {"size":2}"#;
    let to = vendor(&[
        (first, r#"{"vars":{"A":"1"},"next":7}"#),
        (
            r#"POST /api/production {"after":7,"size":2}"#,
            r#"{"vars":{"B":"2"},"next":null}"#,
        ),
    ]);
    let found = find(&cursor(", after = \"{{ next_page }}\"", "/next"), &to);
    assert_eq!(shown(&found.stores[0]), ["A=1", "B=2"]);

    // Without {{ next_page }} the pointer holds the whole address of the page.
    let toml = r#"
[[Read]]
Request = "GET /{{ project }}/{{ environment }}?limit=2"
VariablesAt = "/vars/*"
NextPage = "/links/next"
"#;
    let page = |next: &str| format!(r#"{{"vars":{{"A":"1"}},"links":{{"next":{next}}}}}"#);
    let one = "GET /api/production?limit=2";
    let to = vendor(&[
        (one, &page("\"https://api.acme.example/more?c=x%2F1\"")),
        ("GET /more?c=x%2F1", r#"{"vars":{"B":"2"},"links":{}}"#),
    ]);
    assert_eq!(shown(&find(toml, &to).stores[0]), ["A=1", "B=2"]);
    for elsewhere in [
        "https://api.acme.example.evil.example/more",
        "https://evil.example/more",
        "http://api.acme.example/more",
        "https://api.acme.example:444/more",
        "https://user@api.acme.example/more",
        "https://api.acme.example@evil.example/more",
        "//evil.example/more",
        "https://api.acme.example\\\\@evil.example/more",
    ] {
        let to = vendor(&[(one, &page(&format!("\"{elsewhere}\"")))]);
        let found = ask(toml, None, AT, false, &to);
        assert!(found.is_err(), "{elsewhere}");
        assert_eq!(to.sent.borrow().len(), 1, "{elsewhere}");
        assert_eq!(found.unwrap_err().kind, Kind::InvalidResponse);
    }
}

#[test]
fn a_check_stops_the_command_before_anything_else() {
    let toml = r#"
[[Read]]
Request = "GET /{{ project }}"
Headers = { Authorization = "Basic {{ token }}", X-Step = "1" }
Capture = { root = "/root" }
FailIfFound = ["/locked", "/errors/0"]

[[Read]]
Request = "GET /{{ root }}/lost"
FailIfFound = "/lost/*"

[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NextPage = "none"
"#;
    let vars = ("GET /api/production", r#"{"vars":{"A":"1"}}"#);
    let lost = ("GET /r/lost", r#"{"lost":[]}"#);
    let to = vendor(&[
        ("GET /api", r#"{"root":"r","locked":false,"errors":[]}"#),
        lost,
        vars,
    ]);
    assert_eq!(shown(&find(toml, &to).stores[0]), ["A=1"]);
    let headers = to.headers.borrow();
    let of = |i: usize, name: &str| {
        let all = headers[i].iter();
        all.filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    // A step's own header stands in for the file's, for that step only.
    assert_eq!(of(0, "authorization"), ["Basic tokenFAKE"]);
    assert_eq!(of(0, "x-step"), ["1"]);
    assert_eq!(of(2, "authorization"), ["Bearer tokenFAKE"]);
    assert!(of(2, "x-step").is_empty());
    drop(headers);

    let root = r#"{"root":"r"}"#;
    for (first, lost, sent) in [
        (r#"{"root":"r","locked":true}"#, r#"{"lost":[]}"#, 1),
        (r#"{"root":"r","errors":["x"]}"#, r#"{"lost":[]}"#, 1),
        // Any entry of a list fails it, whatever is in it.
        (root, r#"{"lost":[""]}"#, 2),
        (root, r#"{"lost":[null]}"#, 2),
    ] {
        let to = vendor(&[("GET /api", first), ("GET /r/lost", lost), vars]);
        assert!(ask(toml, None, AT, false, &to).is_err(), "{first} {lost}");
        assert_eq!(to.sent.borrow().len(), sent);
    }
}

#[test]
fn a_lookup_finds_one_thing_or_stops() {
    let toml = r#"
[[Read]]
Request = "GET /envs"
Capture = { env_id = "/envs/*/id" }
KeepIf = { "/slug" = "{{ environment }}" }
NextPage = "none"

[[Read]]
Request = "GET /{{ project }}/{{ env_id }}"
VariablesAt = "/vars/*"
NextPage = "none"
"#;
    let vars = ("GET /api/e2", r#"{"vars":{"A":"1"}}"#);
    let envs = |rows: &str| format!(r#"{{"envs":[{rows}]}}"#);
    let mine = r#"{"id":"e2","slug":"production"}"#;
    let other = r#"{"id":"e1","slug":"preview"}"#;
    let to = vendor(&[("GET /envs", &envs(&format!("{other},{mine}"))), vars]);
    assert_eq!(shown(&find(toml, &to).stores[0]), ["A=1"]);
    let to = vendor(&[("GET /envs", &envs(other)), vars]);
    let none = ask(toml, None, AT, false, &to).unwrap_err();
    assert_eq!(none.kind, Kind::NotFound);
    let to = vendor(&[("GET /envs", &envs(&format!("{mine},{mine}"))), vars]);
    stops(ask(toml, None, AT, false, &to), Kind::InvalidResponse, "");
    assert_eq!(to.sent.borrow().len(), 1);
}

#[test]
fn an_empty_list_is_an_empty_store_only_for_a_push() {
    let toml = r#"
[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NextPage = "none"
"#;
    let null = || vendor(&[("GET /api/production", r#"{"vars":null}"#)]);
    stops(
        ask(toml, None, AT, false, &null()),
        Kind::InvalidResponse,
        "",
    );
    let found = ask(toml, None, AT, true, &null()).unwrap();
    assert!(found.stores[0].entries.is_empty());
    // A list that is not there is a wrong pointer, for both.
    for pushing in [true, false] {
        let to = vendor(&[("GET /api/production", r#"{"data":{}}"#)]);
        stops(ask(toml, None, AT, pushing, &to), Kind::InvalidResponse, "");
    }
}

/// The two addresses of the contract, and every pair of small ones, through the
/// whole engine: what is accepted never sends another address's request.
#[test]
fn two_addresses_never_send_one_request() {
    let read = |request: &str, more: &str| {
        format!(
            "\n[[Read]]\nRequest = \"{request}\"\n{more}VariablesAt = \"/vars/*\"\nNextPage = \"none\"\n"
        )
    };
    let joined = read("GET /vaults/{{ project }}-{{ environment }}", "");
    let to = vendor(&[("GET /vaults/api-eu-production", r#"{"vars":{"A":"1"}}"#)]);
    let refused = ask(&joined, None, ("", "api", "eu-production"), false, &to);
    let fault = refused.unwrap_err();
    assert_eq!((fault.kind, fault.kind.exit()), (Kind::Invalid, 3));
    let words = fault.words.unwrap();
    assert!(words.message.contains("another address could mean"));
    assert!(words.fix.contains("\"-\""), "{}", words.fix);
    assert!(to.sent.borrow().is_empty());
    assert!(ask(&joined, None, ("", "api-eu", "production"), false, &to).is_ok());

    let parts = |slash: bool| {
        let mut out = vec!["a".to_string(), "b".into()];
        for joint in ["-", "--", "_", ".", " ", "-a-", "e"] {
            for (x, y) in [("a", "a"), ("a", "b"), ("b", "a")] {
                out.push(format!("{x}{joint}{y}"));
            }
        }
        if slash {
            out.extend(["a/b", "a/a", "a/b/a", "a/vars/b"].map(String::from));
        }
        out
    };
    for (toml, org) in [
        (joined, false),
        (read("GET /{{ project }}/{{ environment }}", ""), false),
        (read("GET /{{ project }}/vars/{{ environment }}", ""), false),
        (read("GET /{{ project }}--{{ environment }}", ""), false),
        (read("GET /{{ project }}-a-{{ environment }}", ""), false),
        (read("GET /{{ environment }}.{{ project }}", ""), false),
        (
            read("GET /{{ org }}-{{ project }}-{{ environment }}", ""),
            true,
        ),
        (
            read("GET /x?p={{ project }}%2D{{ environment }}", ""),
            false,
        ),
        (
            read(
                "POST /x",
                "Body = { at = \"{{ org }}/{{ project }}/{{ environment }}\" }\n",
            ),
            true,
        ),
        (
            read(
                "GET /x",
                "Headers = { X-At = \"{{ project }}_{{ environment }}\" }\n",
            ),
            false,
        ),
    ] {
        let orgs = if org {
            parts(false)
        } else {
            vec![String::new()]
        };
        let few = |n: usize| if org { n.min(12) } else { n };
        let mut seen: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        let mut accepted = 0;
        for o in orgs.iter().take(12) {
            let projects = parts(true);
            for p in projects.iter().rev().take(few(projects.len())) {
                for e in parts(false).iter().take(12) {
                    let to = vendor(&[]);
                    let kind = ask(&toml, None, (o, p, e), false, &to).unwrap_err().kind;
                    if kind == Kind::Invalid {
                        assert!(to.sent.borrow().is_empty());
                        continue;
                    }
                    accepted += 1;
                    let sent = format!("{:?}{:?}", to.sent.borrow(), to.headers.borrow());
                    let at = (o.clone(), p.clone(), e.clone());
                    if let Some(before) = seen.insert(sent.clone(), at.clone()) {
                        panic!("{before:?} and {at:?} both send {sent}");
                    }
                }
            }
        }
        assert!(accepted > 20, "{accepted} accepted for {toml}");
    }
}

/// A secret and a variable of one name, from two places.
#[test]
fn a_shared_secret_does_not_hide_this_places_own_variable() {
    let store = |kind: &str| {
        let keep = r#"[{ "/scope" = "{{ environment }}" }, { "/scope" = "*" }]"#;
        let read = listed(keep, "").replace("[[Read]]", "[[Store.Read]]");
        let read = read.replace("/vars", &format!("/{kind}"));
        format!("\n[[Store]]\nType = \"{kind}\"\n{read}")
    };
    let toml = store("secrets") + &store("variables");
    let read = |secret: &str, variable: &str| {
        let row = |value: &str, scope: &str| {
            format!(r#"[{{"id":1,"key":"A","value":"{value}","scope":"{scope}"}}]"#)
        };
        let to = vendor(&[
            ("GET /api/secrets", &row("secretFAKE", secret)),
            ("GET /api/variables", &row("plainFAKE", variable)),
        ]);
        let found = find(&toml, &to);
        let spec = Spec::parse("acme", &format!("{HEAD}{toml}")).unwrap();
        let keys = found.keys(&spec);
        assert_eq!(keys.len(), 1);
        keys[0].value.clone().unwrap()
    };
    assert_eq!(read("*", "production"), "plainFAKE");
    assert_eq!(read("production", "production"), "secretFAKE");
    assert_eq!(read("production", "*"), "secretFAKE");
    assert_eq!(read("*", "*"), "secretFAKE");
}

#[test]
fn a_pattern_in_a_list_of_scopes_stops_the_read_too() {
    let keep = r#"[{ "/scope" = "{{ environment }}" }, { "/scope" = "*" }]"#;
    let at = |scope: &str| {
        let row = format!(r#"[{{"id":1,"key":"A","value":"x","scope":{scope}}}]"#);
        ask(&listed(keep, ""), None, AT, false, &rows(&row))
    };
    for scope in [r#"["prod*"]"#, r#"["preview","*tion"]"#, r#"["*","prod*"]"#] {
        stops(at(scope), Kind::InvalidResponse, "pattern");
    }
    for (scope, wanted) in [
        (r#"["production","prod*"]"#, vec!["A=x (joint)"]),
        (r#"["preview","rev*"]"#, vec![]),
        (r#"["*"]"#, vec!["A=x (shared)"]),
    ] {
        assert_eq!(shown(&at(scope).unwrap().stores[0]), wanted, "{scope}");
    }
}

#[test]
fn a_member_written_twice_stops_the_read() {
    let toml = r#"
[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NextPage = "none"
"#;
    let at = |body: &str| {
        ask(
            toml,
            None,
            AT,
            false,
            &vendor(&[("GET /api/production", body)]),
        )
    };
    for body in [
        r#"{"vars":{"A":"oneFAKE","A":"twoFAKE"}}"#,
        r#"{"vars":{"A":"oneFAKE","\u0041":"oneFAKE"}}"#,
        r#"{"vars":{"A":"1"},"vars":{}}"#,
        r#"{"vars":{"A":"1"},"other":[{"x":1,"x":1}]}"#,
    ] {
        stops(at(body), Kind::InvalidResponse, "twice");
    }
    let good = r#"{"vars":{"A":"1","B":18446744073709551615,"C":-3,"D":true,"E":null},"x":[{"A":1},{"A":1}]}"#;
    assert_eq!(
        shown(&at(good).unwrap().stores[0]),
        ["A=1", "B=18446744073709551615", "C=-3", "D=true", "E unset"]
    );
    stops(at("{\"vars\":{}} x"), Kind::InvalidResponse, "not JSON");

    // The object that is kept as text, too.
    let toml = r#"
[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
JsonVariablesIn = "{{ project }}"
NextPage = "none"
"#;
    let body = r#"{"vars":{"api":"{\"A\":\"oneFAKE\",\"A\":\"twoFAKE\"}"}}"#;
    let to = vendor(&[("GET /api/production", body)]);
    stops(
        ask(toml, None, AT, false, &to),
        Kind::InvalidResponse,
        "twice",
    );
}

#[test]
fn keep_if_compares_large_numbers_exactly() {
    let keep = r#"{ "/scope" = "{{ environment }}", "/team" = 9007199254740993 }"#;
    let at = |team: &str| {
        let row =
            format!(r#"[{{"id":1,"key":"A","value":"x","scope":"production","team":{team}}}]"#);
        shown(&find(&listed(keep, ""), &rows(&row)).stores[0]).len()
    };
    assert_eq!(at("9007199254740993"), 1);
    assert_eq!(at("9007199254740992"), 0);
    assert_eq!(at("9007199254740992.0"), 0);
    let keep = keep.replace("9007199254740993", "7");
    let row = r#"[{"id":1,"key":"A","value":"x","scope":"production","team":7.0}]"#;
    let found = find(&listed(&keep, ""), &rows(row));
    assert_eq!(shown(&found.stores[0]), ["A=x"]);
}

#[test]
fn a_dropped_name_is_free_only_when_its_place_is_another() {
    let taken = |keep: &str| {
        let found = find(
            &listed(keep, ""),
            &rows(
                r#"[
                {"id":1,"key":"MINE","value":"a","scope":"production","type":"env"},
                {"id":2,"key":"CERT","value":"b","scope":"production","type":"file"},
                {"id":3,"key":"SHARED_CERT","value":"c","scope":"*","type":"file"},
                {"id":4,"key":"THEIRS","value":"d","scope":"staging","type":"env"},
                {"id":5,"key":"THEIR_CERT","value":"e","scope":"staging","type":"file"}]"#,
            ),
        );
        found.stores[0].taken.iter().cloned().collect::<Vec<_>>()
    };
    let one = r#"{ "/scope" = "{{ environment }}", "/type" = "env" }"#;
    assert_eq!(taken(one), ["CERT"]);
    let two = r#"[{ "/scope" = "{{ environment }}", "/type" = "env" }, { "/scope" = "*", "/type" = "env" }]"#;
    assert_eq!(taken(two), ["CERT", "SHARED_CERT"]);
}

#[test]
fn what_is_of_another_kind_is_told_apart_from_a_bad_name() {
    let account = ("GET /accounts?name=acme", r#"{"result":[{"id":"ac1"}]}"#);
    let to = vendor(&[
        account,
        (
            "GET /ac1/api/production/settings",
            r#"{"result":{"bindings":[
                {"name":"KEY","type":"secret_text"},{"name":"LOG","type":"plain_text","text":"on"},
                {"name":"no-name","type":"secret_text"},
                {"name":"FLAGS","type":"json"},{"name":"my-db","type":"d1"}]}}"#,
        ),
    ]);
    let found = ask(
        WORKERS,
        Some("workers"),
        ("acme", "api", "production"),
        false,
        &to,
    )
    .unwrap();
    assert_eq!(found.skipped(), ["no-name"]);
    assert_eq!(found.other_kind(), ["FLAGS", "my-db"]);

    // Another environment's entry is no other kind.
    let keep = r#"{ "/scope" = "{{ environment }}" }"#;
    let row = r#"[{"id":1,"key":"A","value":"x","scope":"staging"}]"#;
    let found = find(&listed(keep, ""), &rows(row));
    assert_eq!(found.other_kind(), [""; 0]);
}
