//! Files and addresses that penv refuses: a value could reach a URL, a key could
//! be lost, or two places could be one.

use std::cell::RefCell;
use std::rc::Rc;

use penv_cloud::{Address, Fetched};
use penv_providers::{
    Ask, Change, Fault, Host, Interpreter, Kind, NoPrograms, Request, Response, Spec, Transport,
    Unreachable,
};

const LIST: &str = r#"
[[Read]]
Request = "GET /s/{{ project }}/{{ environment }}"
VariablesAt = "/v/*"
NextPage = "none"
"#;
const WRITE: &str = r#"
[[Write]]
Request = "PUT /s/{{ project }}/{{ environment }}/{{ name }}"
Body = { v = "{{ value }}" }
"#;
const UNSET: &str = r#"
[[Unset]]
Request = "DELETE /s/{{ project }}/{{ environment }}/{{ name }}"
"#;
const DOCUMENT: &str = r#"
[[Read]]
Request = "GET /s/{{ project }}/{{ environment }}"
VariablesAt = "/d/*"
NextPage = "none"

[[Write]]
Request = "GET /s/{{ project }}/{{ environment }}"
Capture = { document = "/d", version = "/ver" }

[[Write]]
Request = "PUT /s/{{ project }}/{{ environment }}?v={{ version }}"
Body = { d = "{{ document }}" }
"#;
/// Lists ids under one path, and reads each value.
const BY_ID: &str = r#"
[[Read]]
Request = "GET /s/{{ project }}"
VariablesAt = "/*"
NameAt = "/n"
KeepIf = { "/env" = "{{ environment }}" }
Capture = { x = "/id" }
NextPage = "none"

[[Read]]
Request = "GET /one/{{ x }}"
ValueAt = "/value"
"#;

fn file(rest: &str) -> String {
    with("https://api.acme.example", "", rest)
}

fn with(url: &str, more: &str, rest: &str) -> String {
    format!(
        "Title = \"Acme\"\nUrl = \"{url}\"\nHeaders = {{ Authorization = \"Bearer {{{{ token }}}}\" }}\n\n[Credential]\ntoken = \"ACME_TOKEN\"\n{more}{rest}"
    )
}

fn found(toml: &str) -> Vec<String> {
    let found = Spec::parse("acme", toml).err().unwrap_or_default();
    found.into_iter().map(|d| d.message).collect()
}

fn loads(toml: &str) {
    assert_eq!(found(toml), Vec::<String>::new(), "{toml}");
}

fn refused(toml: &str, says: &str) {
    let found = found(toml);
    assert!(
        found.iter().any(|message| message.contains(says)),
        "wanted {says}, got {found:#?}\n{toml}"
    );
}

/// Gives one answer to everything.
struct Says {
    body: String,
    sent: RefCell<Vec<String>>,
}

impl Transport for Says {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let line = format!("{} {}", request.method, request.url);
        self.sent.borrow_mut().push(line);
        Ok(Response {
            status: 200,
            headers: Vec::new(),
            body: self.body.clone().into_bytes(),
        })
    }
}

struct Vendor {
    says: Rc<Says>,
    provider: Interpreter,
}

fn vendor(toml: &str, body: &str) -> Vendor {
    let says = Rc::new(Says {
        body: body.to_string(),
        sent: RefCell::default(),
    });
    let env = [("ACME_TOKEN", "tokenFAKE"), ("ACME_SEP", "-")];
    let env = env.map(|(k, v)| (k.to_string(), v.to_string()));
    let host = Host {
        url: None,
        env: Rc::new(env.into()),
        withheld: false,
        transport: says.clone(),
        programs: Rc::new(NoPrograms),
    };
    let spec = Spec::parse("acme", toml).unwrap_or_else(|found| panic!("{found:#?}"));
    Vendor {
        says,
        provider: Interpreter::new(spec, None, host),
    }
}

impl Vendor {
    fn asked<T>(&self, project: &str, environment: &str, ask: impl FnOnce(&Ask) -> T) -> T {
        let at = Address::new("", project, environment);
        ask(&Ask {
            at: &at,
            environment,
            now: 0,
        })
    }

    fn read(&self, project: &str, environment: &str) -> Result<Vec<String>, Fault> {
        let read = self.asked(project, environment, |ask| self.provider.read(ask))?;
        Ok(match read {
            Fetched::Body { body, .. } => body.keys.into_iter().map(|key| key.name).collect(),
            _ => Vec::new(),
        })
    }

    /// The address is refused, and nothing was sent.
    fn refuses(&self, project: &str, environment: &str) -> String {
        self.says.sent.borrow_mut().clear();
        let fault = self.read(project, environment).unwrap_err();
        assert_eq!(fault.kind, Kind::Invalid, "{fault:?}");
        assert_eq!(*self.says.sent.borrow(), Vec::<String>::new());
        fault.words.unwrap().message
    }
}

/// `a_b` + `c` + KEY and `a` + `b` + `c_KEY` are both `a_b_c_KEY`.
#[test]
fn a_name_after_three_parts_leaves_no_doubt_where_each_ends() {
    let toml = file(
        r#"
[[Read]]
Request = "GET /s"
VariablesAt = "/*"
NameMatch = "{{ project }}_{{ environment }}_{{ name }}"
NextPage = "none"
"#,
    );
    let vendor = vendor(&toml, r#"{"a_b_c_KEY": "1", "a_b_KEY": "2"}"#);
    assert!(vendor.refuses("a_b", "c").contains("The project"));
    assert!(vendor.refuses("a", "b_c").contains("The environment"));
    // The order is the vendor's or the alphabet's, as serde_json was built.
    let mut keys = vendor.read("a", "b").unwrap();
    keys.sort();
    assert_eq!(keys, ["KEY", "c_KEY"]);
}

/// `a` + `7-b` and `a-7` + `b` are both `a-7-7-b` when the id is 7.
#[test]
fn an_id_between_two_parts_joins_them_with_the_text_after_it() {
    let toml = file(
        r#"
[[Read]]
Request = "GET /me"
Capture = { me = "/id" }

[[Read]]
Request = "GET /s/{{ project }}-{{ me }}-{{ environment }}"
VariablesAt = "/v/*"
NextPage = "none"
"#,
    );
    let vendor = vendor(&toml, r#"{"id": 7, "v": {"A": "1"}}"#);
    vendor.refuses("a", "7-b");
    assert_eq!(vendor.read("a-7", "b").unwrap(), ["A"]);
    let urls = vendor.says.sent.borrow();
    assert!(urls.last().unwrap().ends_with("/s/a-7-7-b"), "{urls:?}");
}

#[test]
fn a_refused_address_never_shows_a_credential() {
    let list = LIST.replace(
        "VariablesAt",
        "Headers = { X-A = \"{{ project }}-{{ token }}-{{ environment }}\" }\nVariablesAt",
    );
    let said = vendor(&file(&list), "{}").refuses("a", "a-tokenFAKE-");
    assert!(!said.contains("tokenFAKE"), "{said}");
}

#[test]
fn two_ways_to_write_one_address_are_refused() {
    // A vendor drops the space at the end of a header.
    let header = LIST.replace("/{{ environment }}", "").replace(
        "VariablesAt",
        "Headers = { X-Env = \"{{ environment }}\" }\nVariablesAt",
    );
    let trimmed = vendor(&file(&header), r#"{"v": {"A": "1"}}"#);
    trimmed.refuses("a", "prod ");
    trimmed.refuses("a ", "prod");
    assert_eq!(trimmed.read("a", "pro d").unwrap(), ["A"]);
    // A + in a query is a space.
    let plus = LIST.replace(
        "/{{ project }}/{{ environment }}",
        "?name={{ project }}+{{ environment }}",
    );
    let plus = vendor(&file(&plus), r#"{"v": {"A": "1"}}"#);
    plus.refuses("a", "b c");
    assert_eq!(plus.read("a b", "c").unwrap(), ["A"]);
    // The environments 0 and 00 are not one member of a list.
    let index = LIST
        .replace("/{{ environment }}", "")
        .replace("/v/*", "/v/{{ environment }}/*");
    let index = vendor(&file(&index), r#"{"v": [{"A": "1"}]}"#);
    assert_eq!(index.read("a", "0").unwrap(), ["A"]);
    assert!(index.read("a", "00").is_err());
}

#[test]
fn a_filter_may_not_hide_the_text_that_joins_two_parts() {
    let joined = |text: &str| file(&LIST.replace("{{ project }}/{{ environment }}", text));
    for text in [
        "{{ project | base64 }}Y{{ environment | base64 }}",
        "{{ project }}-{{ environment | base64 }}",
        "{{ project | json }}-{{ environment }}",
    ] {
        refused(&joined(text), "has a filter and stands beside another part");
    }
    loads(&joined("{{ project | base64 }}/{{ environment | base64 }}"));
}

#[test]
fn a_list_missing_in_one_group_fails_the_read() {
    let toml = file(&LIST.replace("/v/*", "/groups/*/vars/*"));
    let read = |body: &str| vendor(&toml, body).read("a", "b");
    for group in [
        "{\"error\": \"x\"}",
        "{\"vars\": null}",
        "{\"vars\": \"x\"}",
    ] {
        let body = format!("{{\"groups\": [{{\"vars\": {{\"A\": \"1\"}}}}, {group}]}}");
        assert!(read(&body).is_err(), "{body}");
    }
    let empty = r#"{"groups": [{"vars": {"A": "1"}}, {"vars": {}}]}"#;
    assert_eq!(read(empty).unwrap(), ["A"]);
}

#[test]
fn a_document_goes_back_only_with_its_version() {
    loads(&file(DOCUMENT));
    let blind = DOCUMENT.replace("?v={{ version }}", "");
    let says = "does not send {{ version }}";
    refused(&file(&blind), says);
    // Asking for the version again after the write is no check.
    let look =
        "\n[[Write]]\nRequest = \"GET /s/{{ project }}/{{ environment }}?v={{ version }}\"\n";
    refused(&file(&format!("{blind}{look}")), says);
    // Only a new document has none, and only a POST just creates.
    let new = |verb: &str| {
        let new = format!("OnlyIf = \"document_missing\"\nRequest = \"{verb}");
        file(&blind.replace("Request = \"PUT", &new))
    };
    loads(&new("POST"));
    refused(&new("PUT"), says);
    let old = "OnlyIf = \"document_exists\"\nRequest = \"PUT";
    refused(&file(&blind.replace("Request = \"PUT", old)), says);
    let header = "Headers = { If-Match = \"{{ version }}\" }\nBody = { d = \"{{ doc";
    loads(&file(&blind.replace("Body = { d = \"{{ doc", header)));
    // As aws-sm: the same Request makes the copy that request_id names current.
    let copy = blind.replace(
        "{{ document }}\"",
        "{{ document }}\", id = \"{{ request_id }}\"",
    );
    let current = "\n[[Write]]\nRequest = \"PUT /s/{{ project }}/{{ environment }}\"\nBody = { to = \"{{ request_id }}\", from = \"{{ version }}\" }\n";
    loads(&file(&format!("{copy}{current}")));
    let note = "\n[[Write]]\nRequest = \"POST /audit/{{ project }}/{{ environment }}\"\nBody = { was = \"{{ version }}\" }\n";
    let elsewhere = current.replace("PUT /s/", "PUT /t/");
    let unnamed = current.replace("to = \"{{ request_id }}\", ", "");
    let not_always = current.replace("Request", "OnlyIf = \"document_exists\"\nRequest");
    for (first, later) in [
        (&blind, note),
        (&copy, note),
        (&blind, current),
        (&copy, &elsewhere),
        (&copy, &unnamed),
        (&copy, &not_always),
    ] {
        refused(&file(&format!("{first}{later}")), says);
    }
}

#[test]
fn a_document_store_has_no_step_for_one_variable() {
    let one = WRITE.replace("Body = { v", "Body = { d");
    refused(&file(&format!("{DOCUMENT}{one}")), "asks once per variable");
    refused(&file(&format!("{DOCUMENT}{UNSET}")), "never runs");
}

#[test]
fn an_unset_says_which_variable() {
    loads(&file(&format!("{LIST}{WRITE}{UNSET}")));
    let all = |unset: &str| file(&format!("{LIST}{WRITE}{unset}"));
    let whole = UNSET.replace("/{{ name }}", "");
    refused(&all(&whole), "DELETE does not say which variable");
    refused(&all(&whole.replace("DELETE", "GET")), "only looks");
    // One good step does not cover for the other.
    refused(&all(&format!("{UNSET}{whole}")), "DELETE does not say");
    refused(
        &file(&format!(
            "{LIST}{WRITE}{}{UNSET}",
            whole.replace("Unset", "Write")
        )),
        "DELETE does not say",
    );
    let says = "This Unset does not say which variable";
    for wipe in [
        "PUT /s/{{ project }}/{{ environment }}\"\nBody = {}",
        "PATCH /s/{{ project }}/{{ environment }}\"\nBody = { v = \"{{ null }}\" }",
        "POST /s/{{ project }}/{{ environment }}/wipe\"",
    ] {
        let wipe = format!("\n[[Unset]]\nRequest = \"{wipe}\n");
        refused(&all(&wipe), says);
        refused(&all(&format!("{UNSET}{wipe}")), says);
        refused(&all(&format!("{wipe}{UNSET}")), says);
    }
    // One that changes nothing may look up what the next one needs.
    let look = "\n[[Unset]]\nRequest = \"GET /s/{{ project }}/{{ environment }}/draft\"\nCapture = { draft = \"/id\" }\n";
    let with = UNSET.replace("{{ name }}\"", "{{ name }}?draft={{ draft }}\"");
    loads(&all(&format!("{look}{with}")));
    // Pages: the key set to null, by its name in the Body.
    let null = "\n[[Unset]]\nRequest = \"PATCH /s/{{ project }}/{{ environment }}\"\nBody = { v = { \"{{ name }}\" = \"{{ null }}\" } }\n";
    loads(&all(null));
}

/// The answer to a step of a Write or an Unset may hold a value as a Read's does.
#[test]
fn no_step_captures_a_value_whatever_it_is_asked_for() {
    let listed = LIST.replace(
        "NextPage",
        "NameAt = \"/n\"\nValueAt = \"/value\"\nNextPage",
    );
    let one = "\n[[Read]]\nRequest = \"GET /one/{{ project }}/{{ environment }}/{{ name }}\"\nValueAt = \"/value\"\n";
    let by_one = LIST.replace("NextPage", "NameAt = \"/n\"\nNextPage") + one;
    let step = |block: &str, request: &str, at: &str| {
        let used = |text: &str| text.replace("{{ name }}\"", "{{ name }}?old={{ old }}\"");
        let (write, unset) = match block {
            "Write" => (used(WRITE), UNSET.to_string()),
            _ => (WRITE.to_string(), used(UNSET)),
        };
        let look =
            format!("\n[[{block}]]\nRequest = \"{request}\"\nCapture = {{ old = \"{at}\" }}\n");
        match block {
            "Write" => format!("{look}{write}{unset}"),
            _ => format!("{write}{look}{unset}"),
        }
    };
    let place = "{{ project }}/{{ environment }}";
    for (reads, request, bad, good) in [
        // The same request as the Read that asks for each.
        (
            &by_one,
            format!("GET /one/{place}/{{{{ name }}}}"),
            "/value",
            "/id",
        ),
        // The list, asked for one variable.
        (
            &listed,
            format!("GET /s/{place}?name={{{{ name }}}}"),
            "/v/0/value",
            "/v/0/id",
        ),
        // The list as it is.
        (&listed, format!("GET /s/{place}"), "/v/0/value", "/v/0/id"),
        // A request no Read makes.
        (
            &listed,
            format!("GET /other/{place}/{{{{ name }}}}"),
            "/data/value",
            "/data/id",
        ),
        (
            &by_one,
            format!("POST /lock/{place}/{{{{ name }}}}"),
            "/value",
            "/id",
        ),
    ] {
        for block in ["Write", "Unset"] {
            if block == "Unset" && request.starts_with("POST") {
                continue;
            }
            refused(
                &file(&format!("{reads}{}", step(block, &request, bad))),
                "must never reach a URL",
            );
            loads(&file(&format!("{reads}{}", step(block, &request, good))));
        }
    }
}

#[test]
fn a_step_that_sends_many_keys_captures_nothing() {
    let many = WRITE
        .replace(
            "PUT /s/{{ project }}/{{ environment }}/{{ name }}",
            "POST /s/{{ project }}/{{ environment }}",
        )
        .replace(
            "{ v = \"{{ value }}\" }",
            "[{ n = \"{{ name }}\", v = \"{{ value }}\" }]\nCapture = { draft = \"/id\" }",
        );
    let publish = "\n[[Write]]\nRequest = \"POST /publish/{{ draft }}\"\n";
    refused(
        &file(&format!("{LIST}{many}{publish}{UNSET}")),
        "sends many variables at once",
    );
}

/// The write would put `kind` where the vendor reads what the entry is.
#[test]
fn a_variable_named_like_a_fixed_member_is_refused_in_the_plan() {
    let body =
        "Body = { \"{{ name }}\" = \"{{ value }}\", kind = \"env\", \"{{ environment }}\" = 1 }";
    let write = WRITE
        .replace("/{{ name }}", "")
        .replace("Body = { v = \"{{ value }}\" }", body);
    let vendor = vendor(&file(&format!("{LIST}{write}{UNSET}")), r#"{"v": {}}"#);
    let change = |name: &str| Change::Set {
        name: name.into(),
        value: "fake".into(),
        sensitive: true,
    };
    let changes = [change("kind"), change("dev"), change("OTHER")];
    let plan = vendor.asked("a", "dev", |ask| vendor.provider.plan(ask, &changes));
    let keys = plan.unwrap().keys;
    let codes: Vec<_> = (keys.iter())
        .map(|key| key.refused.as_ref().map(|words| words.code))
        .collect();
    assert_eq!(codes, [Some("name_taken"), Some("name_taken"), None]);
}

#[test]
fn a_setting_never_picks_the_domain() {
    let setting = "\n[Setting]\nx = \"ACME_X\"\n";
    for url in [
        "https://{{ x }}.com",
        "https://{{ x }}.com.",
        "https://{{ x }}.vendor.com.",
        "https://{{ x }}..com",
        "https://{{ x }}.com:443",
        "https://{{ x }}.com:4.4",
        "https://{{ x }}.co.uk",
        "https://{{ x }}.vendor.com:0",
        "https://{{ x }}.vendor.com:{{ x }}",
        "https://{{ x }}.vendor.com/{{ x }}",
        "https://{{ x }}.0.0.1",
        "https://a-{{ x }}.vendor.com",
        "https://[{{ x }}.a.b]",
    ] {
        refused(
            &with(url, setting, LIST),
            "Url is not https with a fixed host",
        );
    }
    for url in [
        "https://{{ x }}.vendor.com",
        "https://{{ x }}.vendor.co.uk",
        "https://api.{{ x }}.vendor.com:8443/v1",
        "{{ x }}",
    ] {
        loads(&with(url, setting, LIST));
    }
    for url in [
        "https://api.acme.example%2eevil.example",
        "https://api.acme.example\u{2024}evil.example",
        "https://a;b.acme.example",
        "https://api_acme.example",
        "https://acme.example:port",
        "https://\\u0000.acme.example",
    ] {
        refused(&with(url, "", LIST), "Url is not https with a fixed host");
    }
    loads(&with("https://acme.example:8443", "", LIST));
}

#[test]
fn a_setting_that_sounds_secret_is_a_credential() {
    let list = LIST.replace("\nVariablesAt", "?z={{ x }}\"\nVariablesAt");
    let list = list.replace("}}\"?z", "}}?z");
    let set = |env: &str| {
        with(
            "https://api.acme.example",
            &format!("\n[Setting]\nx = \"{env}\"\n"),
            &list,
        )
    };
    for env in [
        "GITHUB_PAT",
        "ACME_PASS",
        "ACME_PWD_FILE",
        "ACME_KEY_ID",
        "BASIC_AUTH",
        "SENTRY_DSN",
        "ACME_CREDENTIAL",
        "ACME_CREDENTIALS",
        "ACME_TOKEN_2",
        "ACME_APIKEY",
    ] {
        refused(&set(env), &format!("{env} looks like a credential"));
    }
    for env in [
        "ACME_PATH",
        "AZURE_KEYVAULT_URL",
        "ACME_AUTHOR",
        "PASSAGE_ID",
    ] {
        loads(&set(env));
    }
}

#[test]
fn a_title_is_one_line_a_person_can_see() {
    let titled = |title: &str| file(LIST).replacen("Acme", title, 1);
    for title in [
        "Acme\\u001b[2K",
        "Acme\\nHost: api.vendor.com",
        "Acme\\u202E",
        "Ac\\u200Bme",
        "Ac\\u00ADme",
        "Acme\\u2028",
    ] {
        refused(
            &titled(title),
            "Title has a line break or a character nobody sees",
        );
    }
    loads(&titled("Acmé (Störe) 株式会社"));
}

#[test]
fn a_capture_never_points_at_a_value_in_another_answer() {
    loads(&file(BY_ID));
    let value = "a value must never reach a URL";
    // The list holds the value that the second Read is asked for.
    refused(&file(&BY_ID.replace("/id\"", "/value\"")), value);
    refused(&file(&BY_ID.replace("/id\"", "/value/raw\"")), value);
    // The list, asked once more before it is read as one.
    let list = LIST.replace(
        "\"/v/*\"",
        "\"/v/*\"\nNameAt = \"/n\"\nValueAt = \"/value\"",
    );
    let first = |at: &str| {
        let read = "\n[[Read]]\nRequest = \"GET /s/{{ project }}/{{ environment }}?first=1\"";
        let list = list.replace("}}\"\nVar", "}}?a={{ x }}\"\nVar");
        file(&format!("{read}\nCapture = {{ x = \"{at}\" }}\n{list}"))
    };
    refused(&first("/v/0/value"), value);
    refused(&first("/v/0"), value);
    loads(&first("/v/0/id"));
    // A document is all values.
    let more = |at: &str| {
        let toml = DOCUMENT.replace(
            "version = \"/ver\"",
            &format!("version = \"/ver\", x = \"{at}\""),
        );
        file(&toml.replace("v={{ version }}", "v={{ version }}&x={{ x }}"))
    };
    refused(&more("/d/A"), value);
    refused(&more("/d"), value);
    loads(&more("/id"));
    refused(&file(&DOCUMENT.replace("\"/ver\"", "\"/d/ver\"")), value);
}

#[test]
fn every_part_of_the_address_steers_the_read() {
    let no = |part: &str| format!("No Read uses {{{{ {part} }}}}");
    // Only the condition that withholds a value has it.
    let withheld = LIST.replace("/{{ environment }}", "").replace(
        "NextPage",
        "NameAt = \"/n\"\nValueAt = \"/v\"\nValueWithheldIf = { \"/e\" = \"{{ environment }}\" }\nNextPage",
    );
    refused(&file(&withheld), &no("environment"));
    // An id was found with it, and nothing asks with the id.
    let lookup = "\n[[Read]]\nRequest = \"GET /p/{{ project }}/{{ environment }}\"\nCapture = { pid = \"/id\" }\n";
    let list = |path: &str| {
        let list = LIST.replace("/s/{{ project }}/{{ environment }}", path);
        file(&format!("{lookup}{list}"))
    };
    refused(&list("/s"), &no("environment"));
    refused(&list("/s"), &no("project"));
    loads(&list("/s/{{ pid }}"));
    loads(&file(BY_ID));
    // A shared table alone does not tell this place from another.
    let shared = BY_ID.replace(
        "{ \"/env\" = \"{{ environment }}\" }",
        "[{ \"/env\" = \"x\" }, { \"/env\" = \"{{ environment }}\" }]",
    );
    refused(&file(&shared), &no("environment"));
}

#[test]
fn every_part_of_the_address_steers_each_change() {
    let neither = |block: &str, part: &str| format!("This {block} uses neither {{{{ {part} }}}}");
    let pathless = |text: &str| text.replace("/{{ environment }}", "");
    let toml = file(&format!("{LIST}{}{UNSET}", pathless(WRITE)));
    refused(&toml, &neither("Write", "environment"));
    let toml = file(&format!("{LIST}{WRITE}{}", pathless(UNSET)));
    refused(&toml, &neither("Unset", "environment"));
    // The document of one place, sent to all of them.
    let put = "PUT /s/{{ project }}/{{ environment }}";
    let toml = file(&DOCUMENT.replace(put, "PUT /s/{{ project }}"));
    refused(&toml, &neither("Write", "environment"));
    let get = "[[Write]]\nRequest = \"GET /s/{{ project }}/{{ environment }}\"";
    let toml = file(&DOCUMENT.replace(get, "[[Write]]\nRequest = \"GET /s/{{ project }}\""));
    refused(&toml, &neither("Write", "environment"));
    // An id found with both is as good, and a lookup changes nothing.
    let by_id = r#"
[[Write]]
Request = "GET /limits"

[[Write]]
OnlyIf = "variable_exists"
Request = "PATCH /one/{{ x }}"
Body = { value = "{{ value }}" }

[[Unset]]
Request = "DELETE /one/{{ x }}"
"#;
    loads(&file(&format!("{BY_ID}{by_id}")));
    // A step's own header takes the place of the file's.
    let headed = LIST.replace("/{{ environment }}", "");
    let headed = with(
        "https://api.acme.example",
        "",
        &format!("{headed}{}{}", pathless(WRITE), pathless(UNSET)),
    )
    .replacen(
        "Headers = {",
        "Headers = { X-Env = \"{{ environment }}\",",
        1,
    );
    loads(&headed);
    let own = headed.replace("Body = {", "Headers = { x-env = \"prod\" }\nBody = {");
    refused(&own, &neither("Write", "environment"));
}
