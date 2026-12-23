//! `plan` and `apply` over vendors that keep what they are sent.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use crypto_box::SecretKey;
use penv_cloud::{Address, b64};
use penv_providers::{
    Action, Ask, Change, Fault, Folder, Host, Interpreter, Kind, NoPrograms, Note, Outcome, Plan,
    Report, Request, Response, Spec, StoreType, Transport, Unreachable,
};
use serde_json::{Value, json};

/// One request, taken apart.
struct Line {
    verb: &'static str,
    path: Vec<String>,
    query: BTreeMap<String, String>,
    body: Value,
}

type Route = fn(&mut Value, &Line) -> (u16, Value);
type Meddle = Box<dyn Fn(&mut Value)>;

/// What goes wrong with one request.
enum Goes {
    /// The vendor does it, and its answer is lost.
    Lost,
    Never,
    /// This answer, and nothing is done.
    Answers(u16, Value),
    /// Somebody else writes first.
    After(Meddle),
}

struct Vendor {
    state: RefCell<Value>,
    route: Route,
    /// By the number of the request that is no read, from 1.
    goes: RefCell<BTreeMap<usize, Goes>>,
    writes: Cell<usize>,
    /// By the number of any request.
    any: RefCell<BTreeMap<usize, Goes>>,
    sent: RefCell<Vec<String>>,
    bodies: RefCell<Vec<Value>>,
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::new(), 0);
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(u8::from_str_radix(&text[at + 1..at + 3], 16).unwrap());
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn line(request: &Request) -> Line {
    let rest = request.url.split_once("://").unwrap().1;
    let target = rest.split_once('/').map_or("", |(_, target)| target);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let pairs = query.split('&').filter(|pair| !pair.is_empty());
    let body = request.body.as_deref().unwrap_or("null");
    Line {
        verb: request.method,
        path: path.split('/').map(decode).collect(),
        query: pairs
            .map(|pair| pair.split_once('=').unwrap())
            .map(|(name, value)| (decode(name), decode(value)))
            .collect(),
        body: serde_json::from_str(body).unwrap(),
    }
}

impl Transport for Vendor {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let line = line(request);
        for text in request
            .headers
            .iter()
            .map(|(_, text)| text)
            .chain([&request.url])
        {
            assert!(!text.contains("FAKE"), "a value outside the body: {text}");
        }
        let written = format!("{} /{}", request.method, line.path.join("/"));
        let target = request
            .headers
            .iter()
            .find(|(name, _)| name == "X-Amz-Target");
        let written = match target {
            Some((_, target)) => target.trim_start_matches("secretsmanager.").to_string(),
            None => written,
        };
        let writes = !written.starts_with("GET")
            && !written.contains("graphql")
            && !written.starts_with("BatchGet")
            && !written.starts_with("GetSecret");
        self.sent.borrow_mut().push(written);
        self.bodies.borrow_mut().push(line.body.clone());
        let number = self.sent.borrow().len();
        let mut goes = self.any.borrow_mut().remove(&number);
        if writes {
            self.writes.set(self.writes.get() + 1);
            goes = goes.or(self.goes.borrow_mut().remove(&self.writes.get()));
        }
        let mut state = self.state.borrow_mut();
        let lost = matches!(goes, Some(Goes::Lost));
        let (status, body) = match goes {
            Some(Goes::Never) => return Err(Unreachable),
            Some(Goes::Answers(status, body)) => (status, body),
            Some(Goes::After(meddle)) => {
                meddle(&mut state);
                (self.route)(&mut state, &line)
            }
            _ => (self.route)(&mut state, &line),
        };
        if lost {
            return Err(Unreachable);
        }
        let body = if body.is_null() {
            Vec::new()
        } else if let Some(raw) = body.as_str().and_then(|body| body.strip_prefix("raw:")) {
            raw.as_bytes().to_vec()
        } else {
            body.to_string().into_bytes()
        };
        Ok(Response {
            status,
            headers: Vec::new(),
            body,
        })
    }
}

/// One folder over one vendor.
struct World {
    vendor: Rc<Vendor>,
    provider: Interpreter,
    at: Address,
}

fn definition(slug: &str) -> String {
    let folder = Folder::built_in(slug).unwrap();
    folder.file("provider.toml").unwrap().to_string()
}

fn world(slug: &str, at: (&str, &str, &str), state: Value, route: Route) -> World {
    let (slug, name) = match slug.split_once('.') {
        Some((slug, name)) => (slug, Some(name)),
        None => (slug, None),
    };
    world_of(slug, name, &definition(slug), at, state, route)
}

fn world_of(
    slug: &str,
    name: Option<&str>,
    toml: &str,
    at: (&str, &str, &str),
    state: Value,
    route: Route,
) -> World {
    let spec = Spec::parse(slug, toml).unwrap_or_else(|d| panic!("{d:#?}"));
    let vendor = Rc::new(Vendor {
        state: RefCell::new(state),
        route,
        goes: RefCell::default(),
        writes: Cell::new(0),
        any: RefCell::default(),
        sent: RefCell::default(),
        bodies: RefCell::default(),
    });
    let env = [
        ("VAULT_ADDR", "https://vault.acme.example"),
        ("VAULT_TOKEN", "token1"),
        ("AWS_ACCESS_KEY_ID", "id1"),
        ("AWS_SECRET_ACCESS_KEY", "key1"),
        ("AWS_REGION", "us-east-1"),
        ("DOPPLER_TOKEN", "token1"),
        ("GITHUB_TOKEN", "token1"),
        ("GITLAB_TOKEN", "token1"),
        ("VERCEL_TOKEN", "token1"),
        ("SUPABASE_ACCESS_TOKEN", "token1"),
        ("CLOUDFLARE_API_TOKEN", "token1"),
        ("ACME_TOKEN", "token1"),
    ];
    let env = env.map(|(name, value)| (name.to_string(), value.to_string()));
    let host = Host {
        url: None,
        env: Rc::new(env.into()),
        withheld: false,
        transport: vendor.clone(),
        programs: Rc::new(NoPrograms),
    };
    World {
        vendor,
        provider: Interpreter::new(spec, name, host),
        at: Address::new(at.0, at.1, at.2),
    }
}

fn set(name: &str, value: &str) -> Change {
    Change::Set {
        name: name.into(),
        value: value.into(),
        sensitive: true,
    }
}

fn plain(name: &str, value: &str) -> Change {
    Change::Set {
        name: name.into(),
        value: value.into(),
        sensitive: false,
    }
}

fn unset(name: &str) -> Change {
    Change::Unset { name: name.into() }
}

impl World {
    fn ask(&self) -> Ask<'_> {
        Ask {
            at: &self.at,
            environment: &self.at.environment,
            now: 1_440_938_160,
        }
    }

    fn plan(&self, changes: &[Change]) -> Result<Plan, Fault> {
        let plan = self.provider.plan(&self.ask(), changes)?;
        assert_eq!(self.vendor.writes.get(), 0, "a plan writes nothing");
        assert!(!format!("{plan:?}").contains("FAKE"));
        Ok(plan)
    }

    fn apply(&self, plan: &Plan) -> Report {
        self.vendor.sent.borrow_mut().clear();
        self.vendor.bodies.borrow_mut().clear();
        let report = self.provider.apply(&self.ask(), plan);
        assert!(!format!("{report:?}").contains("FAKE"), "{report:?}");
        report
    }

    #[track_caller]
    fn run(&self, changes: &[Change]) -> Report {
        let plan = self.plan(changes);
        self.apply(&plan.unwrap_or_else(|f| panic!("{f:?}")))
    }

    /// The write goes wrong so, by its number.
    fn goes(&self, number: usize, how: Goes) -> &World {
        self.vendor.goes.borrow_mut().insert(number, how);
        self
    }

    fn sent(&self) -> Vec<String> {
        self.vendor.sent.borrow().clone()
    }

    fn state(&self) -> Value {
        self.vendor.state.borrow().clone()
    }
}

fn outcomes(report: &Report) -> Vec<Outcome> {
    report.keys.iter().map(|key| key.outcome).collect()
}

fn kind(report: &Report) -> Option<Kind> {
    report.fault.as_ref().map(|fault| fault.kind)
}

fn message(report: &Report) -> String {
    let fault = report.fault.as_ref().expect("no fault");
    fault.words.as_ref().unwrap().message.clone()
}

fn actions(plan: &Plan) -> Vec<Action> {
    plan.keys.iter().map(|key| key.action).collect()
}

fn refusals(plan: &Plan) -> Vec<Option<&str>> {
    let keys = plan.keys.iter();
    keys.map(|key| key.refused.as_ref().map(|words| words.code))
        .collect()
}

/// A name the config maps to one is written like any other, and no other odd name is.
#[test]
fn a_mapped_name_that_is_no_variable_is_written() {
    let mut world = vault(json!({"db-url": "old", "x-y": "kept"}), 3);
    let plan = world.plan(&[set("db-url", "new_FAKE_1")]).unwrap();
    assert_eq!(refusals(&plan), [Some("name_refused")]);

    let names = ["db-url".to_string()];
    world.provider = world.provider.with_mapped(names);
    let report = world.run(&[set("db-url", "new_FAKE_1")]);
    assert_eq!(outcomes(&report), [Outcome::Stored], "{report:?}");
    let data = json!({"db-url": "new_FAKE_1", "x-y": "kept"});
    assert_eq!(world.state()["data"], data);
    world.vendor.writes.set(0);
    assert_eq!(outcomes(&world.run(&[unset("db-url")])), [Outcome::Deleted]);

    world.vendor.writes.set(0);
    let plan = world.plan(&[set("x-y", "new_FAKE_1")]).unwrap();
    assert_eq!(refusals(&plan), [Some("name_refused")]);
}

#[test]
fn the_target_names_the_host_and_every_setting_with_its_variable() {
    let at = |world: &World| world.provider.target(&world.at).unwrap();
    let vault = at(&vault(json!({}), 1));
    assert_eq!(vault.host, "vault.acme.example");
    assert_eq!(vault.host_from, ["VAULT_ADDR"]);
    assert!(vault.settings.is_empty(), "the namespace is not set");
    let state = json!({});
    let aws = world("aws-sm", ("acme", "api", "production"), state, vault_route);
    let aws = at(&aws);
    assert_eq!(aws.host_from, ["AWS_REGION"]);
    let settings: Vec<_> = aws.settings.iter().map(|s| (&*s.value, &*s.env)).collect();
    assert_eq!(settings, [("us-east-1", "AWS_REGION")]);
}

// ---------- Vault: one document with a version

/// `{"data": {..} or null, "version": n}`
fn vault_route(state: &mut Value, line: &Line) -> (u16, Value) {
    assert_eq!(line.path, ["v1", "secret", "data", "api", "production"]);
    if line.verb == "GET" {
        return match &state["data"] {
            Value::Null if state["version"] == 0 => (404, json!({"errors": []})),
            Value::Null => (
                404,
                json!({"data": {"data": null, "metadata": {"version": state["version"]}}}),
            ),
            data => (
                200,
                json!({"data": {"data": data, "metadata": {"version": state["version"]}}}),
            ),
        };
    }
    if line.body["options"]["cas"] != state["version"] {
        return (400, json!({"errors": ["check-and-set FAKE_echo"]}));
    }
    state["data"] = line.body["data"].clone();
    state["version"] = (state["version"].as_i64().unwrap() + 1).into();
    (200, json!({"data": {"version": state["version"]}}))
}

fn vault(data: Value, version: i64) -> World {
    let state = json!({"data": data, "version": version});
    world("vault", ("secret", "api", "production"), state, vault_route)
}

#[test]
fn a_document_is_put_back_whole_with_the_planned_keys_changed() {
    let world = vault(
        json!({"A": "FAKE_a", "B": "FAKE_b", "PORT": 5432, "TLS": {"x": [0.5]}}),
        7,
    );
    let changes = [
        set("A", "FAKE_new"),
        set("NEW", "FAKE_n"),
        set("PORT", "5432"),
        unset("B"),
        unset("GONE"),
    ];
    let plan = world.plan(&changes).unwrap();
    assert_eq!(
        actions(&plan),
        [
            Action::Replace,
            Action::New,
            Action::Same,
            Action::Delete,
            Action::NotHere
        ]
    );
    assert_eq!(plan.stays, ["TLS"]);
    assert!(plan.keys[0].document && plan.keys[0].read_back && !plan.empty);
    let report = world.apply(&plan);
    assert_eq!(
        outcomes(&report),
        [
            Outcome::Stored,
            Outcome::Stored,
            Outcome::Unchanged,
            Outcome::Deleted,
            Outcome::Unchanged
        ]
    );
    assert!(report.ok() && report.exit() == 0 && !report.pending);
    assert_eq!(
        world.state()["data"],
        json!({"A": "FAKE_new", "NEW": "FAKE_n", "PORT": 5432, "TLS": {"x": [0.5]}})
    );
    // The document's own GET checks the plan, and the last one reads back.
    let sent: Vec<_> = world
        .sent()
        .iter()
        .map(|line| line[..4].to_string())
        .collect();
    assert_eq!(sent, ["GET ", "POST", "GET "]);
}

#[test]
fn a_document_that_is_missing_or_deleted_is_made() {
    for (version, stored) in [(0, 1), (7, 8)] {
        let world = vault(Value::Null, version);
        let plan = world.plan(&[set("A", "FAKE_a")]).unwrap();
        assert!(plan.empty);
        assert_eq!(actions(&plan), [Action::New]);
        assert!(world.apply(&plan).ok());
        assert_eq!(
            world.state(),
            json!({"data": {"A": "FAKE_a"}, "version": stored})
        );
    }
}

#[test]
fn a_document_somebody_else_wrote_is_written_once_more_or_is_a_conflict() {
    let other = |key: &'static str, value: &'static str| {
        Goes::After(Box::new(move |state: &mut Value| {
            state["data"][key] = value.into();
            state["version"] = (state["version"].as_i64().unwrap() + 1).into();
        }))
    };
    // Another key moved: both writes last.
    let world = vault(json!({"A": "FAKE_a"}), 1);
    world.goes(1, other("OTHER", "FAKE_o"));
    let report = world.run(&[set("A", "FAKE_new")]);
    assert_eq!(outcomes(&report), [Outcome::Stored]);
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        world.state()["data"],
        json!({"A": "FAKE_new", "OTHER": "FAKE_o"})
    );
    assert_eq!(world.vendor.writes.get(), 2);

    // Twice is enough.
    let world = vault(json!({"A": "FAKE_a"}), 1);
    world
        .goes(1, other("OTHER", "FAKE_o"))
        .goes(2, other("OTHER", "FAKE_p"));
    let report = world.run(&[set("A", "FAKE_new")]);
    assert_eq!(
        (outcomes(&report), kind(&report)),
        (vec![Outcome::NotStored], Some(Kind::Conflict))
    );
    assert_eq!(world.vendor.writes.get(), 2);

    // The planned key moved: never over it.
    let world = vault(json!({"A": "FAKE_a"}), 1);
    world.goes(1, other("A", "FAKE_theirs"));
    let report = world.run(&[set("A", "FAKE_new")]);
    assert_eq!(
        (outcomes(&report), kind(&report)),
        (vec![Outcome::Changed], Some(Kind::Conflict))
    );
    assert_eq!((report.exit(), world.vendor.writes.get()), (1, 1));
    assert!(
        message(&report).contains("Yours is not current"),
        "{}",
        message(&report)
    );

    // And before the first write: nothing is sent.
    let world = vault(json!({"A": "FAKE_a"}), 1);
    let plan = world.plan(&[set("A", "FAKE_new")]).unwrap();
    world.vendor.state.borrow_mut()["data"]["A"] = "FAKE_theirs".into();
    let report = world.apply(&plan);
    assert_eq!(
        (outcomes(&report), kind(&report)),
        (vec![Outcome::NotSent], Some(Kind::Conflict))
    );
    assert!(message(&report).contains("Nothing was sent"));
    assert_eq!(world.vendor.writes.get(), 0);
}

#[test]
fn a_document_write_without_an_answer_is_looked_at_and_not_repeated() {
    let written = |how: Goes| {
        let world = vault(json!({"A": "FAKE_a"}), 1);
        world.goes(1, how);
        let report = world.run(&[set("A", "FAKE_new")]);
        assert_eq!(world.vendor.writes.get(), 1);
        (outcomes(&report)[0], kind(&report))
    };
    assert_eq!(written(Goes::Lost), (Outcome::Stored, None));
    assert_eq!(
        written(Goes::Never),
        (Outcome::NotStored, Some(Kind::Offline))
    );
    for (status, kind) in [
        (503, Kind::Unavailable),
        (403, Kind::Denied),
        (429, Kind::RateLimited),
        (400, Kind::InvalidResponse),
        (204, Kind::InvalidResponse),
        (307, Kind::InvalidResponse),
    ] {
        let answer = Goes::Answers(status, json!({"errors": ["FAKE_new"]}));
        assert_eq!(
            written(answer),
            (Outcome::NotStored, Some(kind)),
            "{status}"
        );
    }
}

#[test]
fn a_document_penv_cannot_put_back_as_it_was_is_left_alone() {
    let world = vault(json!({"A": "FAKE_a", "B": {"x": 1}}), 1);
    let plan = world
        .plan(&[set("A", "FAKE_new"), set("B", "FAKE_b"), unset("B2")])
        .unwrap();
    assert_eq!(refusals(&plan), [None, Some("not_text"), None]);
    let report = world.apply(&plan);
    assert_eq!(
        world.vendor.sent.borrow().len(),
        0,
        "one refused key stops the plan"
    );
    assert_eq!(outcomes(&report)[0], Outcome::NotSent);
    assert_eq!(report.exit(), 3);

    // A number Rust writes another way.
    fn odd(_: &mut Value, line: &Line) -> (u16, Value) {
        assert_eq!(line.verb, "GET");
        let raw = r#"raw:{"data":{"data":{"A":"FAKE_a","N":{"x":1.10}},"metadata":{"version":1}}}"#;
        (200, raw.into())
    }
    let at = ("secret", "api", "production");
    let world = world_of("vault", None, &definition("vault"), at, Value::Null, odd);
    let report = world.run(&[set("A", "FAKE_new")]);
    assert_eq!(outcomes(&report), [Outcome::NotSent]);
    assert!(message(&report).contains("cannot copy exactly"));
}

// ---------- AWS: a document in a string, made current by its version

/// `{"text": "{..}" or null, "version": "v1", "own": {name: text}, "pending": id}`
fn aws_route(state: &mut Value, line: &Line) -> (u16, Value) {
    let body = &line.body;
    let place = "acme/platform/api/production";
    let refuse = |code: &str| (400, json!({"__type": code, "Message": "FAKE_echo"}));
    if body.get("Filters").is_some() {
        let mut all: Vec<Value> = Vec::new();
        if let Some(text) = state["text"].as_str() {
            all.push(json!({"Name": place, "SecretString": text}));
        }
        for (name, text) in state["own"].as_object().into_iter().flatten() {
            all.push(json!({"Name": format!("{place}/{name}"), "SecretString": text}));
        }
        return (200, json!({"SecretValues": all}));
    }
    if body.get("VersionStage").is_some() {
        if body["RemoveFromVersionId"] != state["version"] {
            return refuse("InvalidParameterException");
        }
        assert_eq!(body["MoveToVersionId"], state["pending"][0]);
        state["version"] = state["pending"][0].clone();
        state["text"] = state["pending"][1].clone();
        return (200, json!({}));
    }
    let id = &body["ClientRequestToken"];
    if body.get("VersionStages").is_some() {
        assert_ne!(*id, state["pending"][0], "an id is used once");
        state["pending"] = json!([id, body["SecretString"]]);
        return (200, json!({"VersionId": id}));
    }
    if body.get("SecretString").is_some() {
        assert_eq!(
            (&state["text"], &body["Name"]),
            (&Value::Null, &json!(place))
        );
        state["text"] = body["SecretString"].clone();
        state["version"] = id.clone();
        return (200, json!({"VersionId": id}));
    }
    assert_eq!(body["SecretId"], place);
    match &state["text"] {
        Value::Null => refuse("ResourceNotFoundException"),
        text => (
            200,
            json!({"SecretString": text, "VersionId": state["version"]}),
        ),
    }
}

fn aws(text: Value, own: Value) -> World {
    let state = json!({"text": text, "version": "v1", "own": own, "pending": []});
    world(
        "aws-sm",
        ("acme", "platform/api", "production"),
        state,
        aws_route,
    )
}

#[test]
fn an_aws_secret_is_stored_beside_the_current_one_and_then_made_current() {
    let world = aws("{\"A\":\"FAKE_a\",\"PORT\":5432}".into(), json!({}));
    let report = world.run(&[set("A", "FAKE \"q\"")]);
    assert!(report.ok(), "{report:?}");
    assert_eq!(world.state()["text"], r#"{"A":"FAKE \"q\"","PORT":5432}"#);
    assert_eq!(
        world.sent(),
        [
            "GetSecretValue",
            "PutSecretValue",
            "UpdateSecretVersionStage",
            "BatchGetSecretValue"
        ]
    );
    let id = world.state()["version"].as_str().unwrap().to_string();
    assert_eq!((id.len(), &id[14..15]), (36, "4"));

    let world = aws(Value::Null, json!({}));
    assert!(world.run(&[set("A", "FAKE_a")]).ok());
    assert_eq!(world.sent()[1], "CreateSecret");
}

#[test]
fn an_aws_conflict_leaves_a_pending_copy_and_says_so() {
    let write = |text: &'static str| {
        let world = aws("{\"A\":\"FAKE_a\"}".into(), json!({}));
        let other = move |state: &mut Value| {
            state["text"] = text.into();
            state["version"] = "v2".into();
        };
        world.goes(2, Goes::After(Box::new(other)));
        let report = world.run(&[set("A", "FAKE_new")]);
        (report, world)
    };
    let (report, _) = write("{\"A\":\"FAKE_theirs\"}");
    assert_eq!(
        (outcomes(&report), report.pending),
        (vec![Outcome::Changed], true)
    );
    assert!(message(&report).contains("a pending copy of it remains"));

    // The second attempt has its own id, which the vendor checks.
    let (report, world) = write("{\"A\":\"FAKE_a\",\"B\":\"FAKE_b\"}");
    assert!(report.ok() && !report.pending, "{report:?}");
    assert_eq!(world.state()["text"], r#"{"A":"FAKE_new","B":"FAKE_b"}"#);
    assert_eq!(world.vendor.writes.get(), 4);
}

#[test]
fn a_key_that_is_its_own_aws_secret_is_not_added_to_the_document() {
    let world = aws("{\"A\":\"FAKE_a\"}".into(), json!({"B": "FAKE_b"}));
    let plan = world.plan(&[set("B", "FAKE_new"), unset("B")]).unwrap();
    assert_eq!(refusals(&plan), [Some("name_refused"); 2], "changed twice");
    for change in [set("B", "FAKE_new"), unset("B")] {
        assert_eq!(
            refusals(&world.plan(&[change]).unwrap()),
            [Some("kept_elsewhere")]
        );
    }
}

// ---------- Doppler: many keys in one request

fn doppler_route(state: &mut Value, line: &Line) -> (u16, Value) {
    let keys = state.as_object_mut().unwrap();
    match line.verb {
        "GET" => {
            let keys = keys
                .iter()
                .map(|(name, value)| (name.clone(), json!({"computed": value})));
            (
                200,
                json!({"secrets": keys.collect::<serde_json::Map<_, _>>()}),
            )
        }
        "POST" => {
            assert!(line.body["secrets"].as_object().unwrap().len() <= 100);
            keys.extend(line.body["secrets"].as_object().unwrap().clone());
            (200, json!({}))
        }
        _ => {
            assert_eq!(line.query["project"], "api");
            assert!(keys.remove(&line.query["name"]).is_some());
            (204, Value::Null)
        }
    }
}

fn doppler(state: Value) -> World {
    world("doppler", ("", "api", "production"), state, doppler_route)
}

#[test]
fn many_keys_go_in_requests_of_a_hundred() {
    let world = doppler(json!({"KEY_7": "FAKE_7", "STAYS": "FAKE_s"}));
    let changes: Vec<_> = (0..250)
        .map(|n| set(&format!("KEY_{n}"), &format!("FAKE_{n}")))
        .collect();
    let plan = world.plan(&changes).unwrap();
    assert_eq!(plan.writes().count(), 249);
    let report = world.apply(&plan);
    assert!(report.ok());
    let sizes: Vec<_> = (world.vendor.bodies.borrow().iter())
        .filter_map(|body| Some(body["secrets"].as_object()?.len()))
        .collect();
    assert_eq!(sizes, [100, 100, 49]);
    assert_eq!(world.state().as_object().unwrap().len(), 251);

    // The second request is refused: the first stays, the third is not sent.
    let world = doppler(json!({}));
    world.goes(2, Goes::Answers(429, json!({"messages": ["FAKE_1"]})));
    let report = world.run(&changes);
    let count = |outcome| outcomes(&report).iter().filter(|o| **o == outcome).count();
    assert_eq!(
        [Outcome::Stored, Outcome::NotStored, Outcome::NotSent].map(count),
        [100, 100, 50]
    );
    assert_eq!((kind(&report), report.exit()), (Some(Kind::RateLimited), 1));
    assert_eq!(report.keys.iter().filter(|key| key.refused).count(), 100);
}

#[test]
fn the_read_after_a_write_says_what_became_of_each_key() {
    let start = || doppler(json!({"A": "FAKE_a", "B": "FAKE_b"}));
    let changes = [set("A", "FAKE_new"), unset("B")];
    let theirs = |state: &mut Value| state["A"] = "FAKE_theirs".into();
    let cases = [
        (
            Goes::Lost,
            [Outcome::Stored, Outcome::NotSent],
            Some(Kind::Offline),
        ),
        (
            Goes::Never,
            [Outcome::NotStored, Outcome::NotSent],
            Some(Kind::Offline),
        ),
        (
            Goes::Answers(503, Value::Null),
            [Outcome::NotStored, Outcome::NotSent],
            Some(Kind::Unavailable),
        ),
        (
            Goes::Answers(202, json!({})),
            [Outcome::NotStored, Outcome::NotSent],
            Some(Kind::InvalidResponse),
        ),
        (
            Goes::Answers(200, json!({})),
            [Outcome::NotStored, Outcome::Deleted],
            None,
        ),
    ];
    for (goes, wanted, fault) in cases {
        let world = start();
        world.goes(1, goes);
        let report = world.run(&changes);
        assert_eq!((outcomes(&report), kind(&report)), (wanted.to_vec(), fault));
        assert!(!report.ok() && report.exit() > 0);
    }

    // Somebody writes between the write and the read.
    let world = start();
    world.goes(2, Goes::After(Box::new(theirs)));
    let report = world.run(&changes);
    assert_eq!(outcomes(&report), [Outcome::Changed, Outcome::Deleted]);
    assert_eq!((kind(&report), report.exit()), (None, 1));

    // The read after gets no answer: list, list, POST, DELETE, list.
    let world = start();
    world.vendor.any.borrow_mut().insert(4, Goes::Never);
    let report = world.run(&changes);
    assert_eq!(outcomes(&report), [Outcome::Unknown, Outcome::Unknown]);
    assert_eq!((kind(&report), report.exit()), (Some(Kind::Offline), 5));
}

#[test]
fn a_plan_that_no_longer_fits_sends_nothing() {
    for (changed, moved) in [("A", true), ("OTHER", false)] {
        let world = doppler(json!({"A": "FAKE_a"}));
        let plan = world
            .plan(&[set("A", "FAKE_new"), set("N", "FAKE_n")])
            .unwrap();
        world.vendor.state.borrow_mut()[changed] = "FAKE_theirs".into();
        let report = world.apply(&plan);
        if moved {
            assert_eq!(kind(&report), Some(Kind::Conflict));
            assert!(message(&report).starts_with("A changed in Doppler"));
            assert_eq!(outcomes(&report), [Outcome::NotSent; 2]);
            assert_eq!(world.vendor.writes.get(), 0);
        } else {
            assert!(report.ok());
        }
    }
    // Nor does one for another address, or one with nothing in it.
    let world = doppler(json!({"A": "FAKE_a"}));
    let plan = world.plan(&[set("A", "FAKE_new")]).unwrap();
    let other = Address::new("", "api", "staging");
    let ask = Ask {
        at: &other,
        environment: "staging",
        now: 0,
    };
    let report = world.provider.apply(&ask, &plan);
    assert_eq!(
        (kind(&report), world.vendor.writes.get()),
        (Some(Kind::Invalid), 0)
    );
    let report = world.run(&[set("A", "FAKE_a"), unset("GONE")]);
    assert!(report.ok() && world.sent().is_empty());
}

#[test]
fn a_change_the_vendor_would_not_keep_is_refused_in_the_plan() {
    let world = doppler(json!({"A": "FAKE_a"}));
    let changes = [
        set("A", "FAKE_${B}"),
        set("a-b", "FAKE_x"),
        set("a", "FAKE_x"),
        set("TWICE", "FAKE_x"),
        unset("TWICE"),
        set("FINE", "FAKE_x"),
    ];
    let plan = world.plan(&changes).unwrap();
    assert_eq!(
        refusals(&plan),
        [
            Some("name_refused"), // `a` is changed too
            Some("name_refused"),
            Some("name_refused"),
            Some("name_refused"),
            Some("name_refused"),
            None
        ]
    );
    let plan = world.plan(&changes[..1]).unwrap();
    assert_eq!(refusals(&plan), [Some("value_refused")]);
    let words = plan.keys[0].refused.as_ref().unwrap();
    assert_eq!(
        words.message,
        "A holds \"${\", which Doppler does not keep as text."
    );
    let report = world.apply(&plan);
    assert_eq!((report.exit(), world.sent().len()), (3, 0));
    let words = report.fault.unwrap().words.unwrap();
    assert_eq!(words.code, "value_refused");

    // Doppler keeps one kind of key, and the plan says that a plain one is a secret there.
    let plan = world.plan(&[plain("LOG", "info")]).unwrap();
    assert_eq!(plan.keys[0].notes, [Note::KeptAsSecret]);
}

// ---------- GitHub: sealed secrets, and variables beside them

fn key() -> SecretKey {
    SecretKey::from([9u8; 32])
}

/// `{"secrets": {name: opened}, "variables": {name: text}}`
fn github_route(state: &mut Value, line: &Line) -> (u16, Value) {
    assert_eq!(
        line.path[..6],
        [
            "repos",
            "acme",
            "api",
            "environments",
            "production",
            &line.path[5]
        ]
    );
    let kind = line.path[5].clone();
    let keys = state[&kind].as_object_mut().unwrap();
    let name = line.path.get(6).cloned();
    match (line.verb, name.as_deref()) {
        ("GET", Some("public-key")) => {
            let key = b64::encode(key().public_key().as_bytes());
            (200, json!({"key_id": "7", "key": key}))
        }
        ("GET", None) => {
            let page: usize = line
                .query
                .get("page")
                .map_or(1, |page| page.parse().unwrap());
            let all = keys.iter().skip(2 * page - 2).take(2);
            let all = all.map(|(name, value)| match kind.as_str() {
                "secrets" => json!({"name": name}),
                _ => json!({"name": name, "value": value}),
            });
            (200, json!({ kind.as_str(): all.collect::<Vec<_>>() }))
        }
        ("PUT", Some(name)) => {
            assert_eq!(line.body["key_id"], "7");
            let sealed = b64::decode(line.body["encrypted_value"].as_str().unwrap()).unwrap();
            let text = String::from_utf8(key().unseal(&sealed).unwrap()).unwrap();
            keys.insert(name.to_string(), text.into());
            (201, Value::Null)
        }
        ("POST", None) => {
            let name = line.body["name"].as_str().unwrap().to_string();
            assert!(!keys.contains_key(&name));
            keys.insert(name, line.body["value"].clone());
            (201, Value::Null)
        }
        ("PATCH", Some(name)) => {
            assert!(keys.contains_key(name));
            keys.insert(name.to_string(), line.body["value"].clone());
            (204, Value::Null)
        }
        ("DELETE", Some(name)) => {
            assert!(keys.remove(name).is_some());
            (204, Value::Null)
        }
        other => panic!("{other:?}"),
    }
}

fn github(secrets: Value, variables: Value) -> World {
    let state = json!({"secrets": secrets, "variables": variables});
    world(
        "github-actions",
        ("acme", "api", "production"),
        state,
        github_route,
    )
}

fn writes(world: &World) -> Vec<String> {
    let place = "/repos/acme/api/environments/production";
    let sent = world.sent().into_iter();
    sent.filter(|line| !line.starts_with("GET") || line.ends_with("public-key"))
        .map(|line| line.replace(place, ""))
        .collect()
}

#[test]
fn a_secret_is_sealed_and_a_plain_key_goes_beside_it() {
    let world = github(
        json!({"A": "FAKE_a"}),
        json!({"LOG": "info", "REGION": "eu", "OLD": "x"}),
    );
    let changes = [
        set("A", "FAKE_new"),
        set("B", "FAKE_b"),
        plain("LOG", "debug"),
        plain("REGION", "eu"),
        plain("HOST", "h"),
        unset("OLD"),
    ];
    let plan = world.plan(&changes).unwrap();
    assert_eq!(
        actions(&plan),
        [
            Action::Replace,
            Action::New,
            Action::Replace,
            Action::Same,
            Action::New,
            Action::Delete
        ]
    );
    let store = |i: usize| plan.keys[i].store.unwrap();
    assert_eq!(
        (store(0), store(2)),
        (StoreType::Secrets, StoreType::Variables)
    );
    assert!(!plan.keys[0].read_back && plan.keys[2].read_back);
    let report = world.apply(&plan);
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        outcomes(&report),
        [
            Outcome::Sent,
            Outcome::Sent,
            Outcome::Stored,
            Outcome::Unchanged,
            Outcome::Stored,
            Outcome::Deleted
        ]
    );
    assert_eq!(
        world.state(),
        json!({"secrets": {"A": "FAKE_new", "B": "FAKE_b"},
               "variables": {"LOG": "debug", "REGION": "eu", "HOST": "h"}})
    );
    assert_eq!(
        writes(&world),
        [
            "GET /secrets/public-key",
            "PUT /secrets/A",
            "PUT /secrets/B",
            "PATCH /variables/LOG",
            "POST /variables",
            "DELETE /variables/OLD"
        ]
    );
}

#[test]
fn a_readable_secret_is_moved_and_never_the_other_way() {
    let world = github(json!({"S": "FAKE_s"}), json!({"KEY": "FAKE_old"}));
    let plan = world.plan(&[set("KEY", "FAKE_new")]).unwrap();
    assert_eq!(plan.keys[0].notes, [Note::WasReadable]);
    let report = world.apply(&plan);
    assert_eq!(outcomes(&report), [Outcome::Sent]);
    assert_eq!(
        world.state(),
        json!({"secrets": {"S": "FAKE_s", "KEY": "FAKE_new"}, "variables": {}})
    );
    assert_eq!(
        writes(&world),
        [
            "GET /secrets/public-key",
            "PUT /secrets/KEY",
            "DELETE /variables/KEY"
        ]
    );

    let plan = world.plan_again(&[plain("S", "FAKE_new")]);
    assert_eq!(refusals(&plan), [Some("is_secret")]);

    // The secret is refused: the old copy stays, or the value would be nowhere.
    let world = github(json!({}), json!({"KEY": "FAKE_old"}));
    world.goes(1, Goes::Answers(422, Value::Null));
    let report = world.run(&[set("KEY", "FAKE_new")]);
    assert_eq!(outcomes(&report), [Outcome::NotStored]);
    assert_eq!(world.state()["variables"], json!({"KEY": "FAKE_old"}));

    // The copy is not deleted: not a success, whatever the vendor said.
    for (goes, fault) in [
        (Goes::Answers(204, Value::Null), None),
        (Goes::Answers(403, Value::Null), Some(Kind::Denied)),
    ] {
        let world = github(json!({}), json!({"KEY": "FAKE_old"}));
        world.goes(2, goes);
        let report = world.run(&[set("KEY", "FAKE_new")]);
        assert_eq!(
            (outcomes(&report), kind(&report)),
            (vec![Outcome::StillReadable], fault)
        );
        assert!(!report.ok());
    }
}

#[test]
fn a_write_only_store_says_sent_and_what_it_does_not_know() {
    let start = || github(json!({"A": "FAKE_a"}), json!({}));
    let changes = [set("A", "FAKE_new"), set("B", "FAKE_b"), set("C", "FAKE_c")];
    for (number, goes, wanted) in [
        (
            1,
            Goes::Lost,
            [Outcome::Unknown, Outcome::NotSent, Outcome::NotSent],
        ),
        (
            2,
            Goes::Lost,
            [Outcome::Sent, Outcome::Sent, Outcome::NotSent],
        ),
        (
            2,
            Goes::Never,
            [Outcome::Sent, Outcome::Unknown, Outcome::NotSent],
        ),
        (
            1,
            Goes::Answers(403, json!({"message": "FAKE_new"})),
            [Outcome::NotStored, Outcome::NotSent, Outcome::NotSent],
        ),
    ] {
        let world = start();
        world.goes(number, goes);
        let report = world.run(&changes);
        assert_eq!(outcomes(&report), wanted);
        assert!(report.fault.is_some());
        assert_eq!(
            world.vendor.writes.get(),
            number,
            "nothing is sent again, or after"
        );
    }
    // A key that is no key: nothing is sent, and no key was refused by name.
    fn no_key(state: &mut Value, line: &Line) -> (u16, Value) {
        match line.path.get(6).map(String::as_str) {
            Some("public-key") => (200, json!({"key_id": "7", "key": "c2hvcnQ="})),
            _ => github_route(state, line),
        }
    }
    let toml = definition("github-actions");
    let state = json!({"secrets": {}, "variables": {}});
    let world = world_of(
        "github-actions",
        None,
        &toml,
        ("acme", "api", "production"),
        state,
        no_key,
    );
    let report = world.run(&changes);
    assert_eq!(
        (outcomes(&report)[0], world.vendor.writes.get()),
        (Outcome::NotSent, 0)
    );
    assert!(message(&report).contains("32 bytes"));
}

// ---------- GitLab and Vercel, against the results of the simulator (provider-four/work)

fn gitlab_route(state: &mut Value, line: &Line) -> (u16, Value) {
    if line.path == ["api", "graphql"] {
        // null: the token may not see them.
        let group = match &state["group"] {
            Value::Null => Value::Null,
            nodes => json!({"__typename": "X", "nodes": nodes}),
        };
        let node = json!({ "inheritedCiVariables": group });
        return (200, json!({"data": {"projects": {"nodes": [node]}}}));
    }
    assert_eq!(line.path[..5], ["api", "v4", "projects", "7", "variables"]);
    let rows = state["rows"].as_array_mut().unwrap();
    if line.verb == "GET" {
        let page: usize = line
            .query
            .get("page")
            .map_or(1, |page| page.parse().unwrap());
        let some: Vec<_> = rows.iter().skip(2 * page - 2).take(2).cloned().collect();
        return (200, some.into());
    }
    let (key, scope) = if line.verb == "POST" {
        (
            line.body["key"].clone(),
            line.body["environment_scope"].clone(),
        )
    } else {
        (
            json!(line.path[5]),
            json!(line.query["filter[environment_scope]"]),
        )
    };
    let at = rows
        .iter()
        .position(|row| row["key"] == key && row["environment_scope"] == scope);
    match (line.verb, at) {
        ("POST", at) => {
            let short = line.body["value"].as_str().unwrap().len() < 8;
            if at.is_some() || line.body["masked"] == true && short {
                return (400, json!({"message": "FAKE_echo"}));
            }
            let mut row = line.body.clone();
            row["variable_type"] = "env_var".into();
            rows.push(row);
            (201, json!({}))
        }
        (_, None) => (404, json!({})),
        ("PUT", Some(at)) => {
            for (name, value) in line.body.as_object().unwrap() {
                rows[at][name] = value.clone();
            }
            (200, json!({}))
        }
        (_, Some(at)) => {
            rows.remove(at);
            (204, Value::Null)
        }
    }
}

fn gl(key: &str, scope: &str, value: Value, masked: bool, raw: bool) -> Value {
    json!({"key": key, "environment_scope": scope, "value": value, "masked": masked, "raw": raw, "variable_type": "env_var"})
}

fn vercel_route(state: &mut Value, line: &Line) -> (u16, Value) {
    assert_eq!(line.query["slug"], "acme");
    let path: Vec<_> = line.path.iter().map(String::as_str).collect();
    let (failed, shared) = (state["failed"].clone(), state["shared"].clone());
    let rows = state["rows"].as_array_mut().unwrap();
    let id = path[path.len() - 1];
    let at = rows.iter().position(|row| row["id"] == id);
    match (line.verb, path.as_slice(), at) {
        ("GET", ["v9", "projects", "api"], _) => (200, json!({"id": "prj_1"})),
        ("GET", ["v1", "env"], _) => (200, json!({"data": shared})),
        ("GET", [.., "env"], _) => {
            let mut rows = rows.clone();
            rows.iter_mut()
                .for_each(|row| row["value"] = "CIPHER".into());
            (
                200,
                json!({"envs": rows, "pagination": {"next": null}, "hiddenProductionEnvCount": 0}),
            )
        }
        ("POST", _, _) => {
            if failed == true {
                return (201, json!({"created": [], "failed": [{"error": {}}]}));
            }
            let mut row = line.body.clone();
            row["id"] = format!("new{}", rows.len()).into();
            rows.push(row);
            (201, json!({"created": {}, "failed": []}))
        }
        (_, _, None) => (404, json!({})),
        ("GET", _, Some(at)) => {
            let mut row = rows[at].clone();
            let hidden = row["type"] == "sensitive";
            row["decrypted"] = (!hidden).into();
            if hidden {
                row.as_object_mut().unwrap().remove("value");
            }
            (200, row)
        }
        ("PATCH", _, Some(at)) => {
            rows[at]["value"] = line.body["value"].clone();
            (200, json!({}))
        }
        (_, _, Some(at)) => {
            rows.remove(at);
            (200, json!({}))
        }
    }
}

fn ve(id: &str, key: &str, target: Value, kind: &str) -> Value {
    json!({"id": id, "key": key, "type": kind, "value": format!("FAKE_{id}"), "target": target, "customEnvironmentIds": []})
}

/// Added and removed rows, or `None` for a refusal that changes nothing.
type Row<'a> = (
    &'a str,
    &'a str,
    Change,
    Option<(usize, usize)>,
    Option<Outcome>,
);

fn compare(slug: &str, at: (&str, &str), state: Value, route: Route, cases: Vec<Row>) {
    for (title, environment, change, wanted, outcome) in cases {
        let name = change.name().to_string();
        let world = world(slug, (at.0, at.1, environment), state.clone(), route);
        let plan = match world.plan(&[change]) {
            Ok(plan) => plan,
            Err(fault) => {
                assert_eq!(wanted, None, "{title}: {fault:?}");
                continue;
            }
        };
        let report = world.apply(&plan);
        let (before, after) = (&state["rows"], &world.state()["rows"]);
        let less = |a: &Value, b: &Value| -> Vec<Value> {
            let rows = a.as_array().unwrap().iter();
            rows.filter(|row| !b.as_array().unwrap().contains(row))
                .cloned()
                .collect()
        };
        let (added, removed) = (less(after, before), less(before, after));
        assert_eq!(
            (added.len(), removed.len()),
            wanted.unwrap_or_default(),
            "{title}: {report:?}"
        );
        for row in added.iter().chain(&removed) {
            assert_eq!(row["key"], name, "{title}");
            let here = [&row["environment_scope"], &row["target"][0]];
            assert!(here.contains(&&json!(environment)), "{title}: {row}");
        }
        let refused = plan.refused().count() > 0 || !report.ok();
        assert!(
            wanted.is_some() || refused || plan.writes().count() == 0,
            "{title}"
        );
        if let Some(outcome) = outcome {
            assert_eq!(outcomes(&report), [outcome], "{title}: {report:?}");
        }
    }
}

#[test]
fn gitlab_writes_only_this_environments_own_entries() {
    let fake = |text: &str| json!(format!("FAKE_{text}"));
    let rows = json!([
        gl("OWN", "production", fake("own"), false, true),
        gl("OWN", "*", fake("star"), true, true),
        gl("STAR", "*", fake("shared"), false, true),
        gl("STAG", "staging", fake("stag"), false, true),
        gl("MASK", "production", fake("mask"), true, true),
        gl("RAW", "production", json!("$X"), false, false),
        gl("RAW", "*", fake("no"), false, true),
        gl("HID", "production", Value::Null, true, true),
        gl("TWO", "production", fake("two"), true, true),
        gl("TWO", "*", fake("all"), true, true),
    ]);
    let state = json!({"rows": rows, "group": []});
    let p = "production";
    let new = |name| set(name, "FAKE_new");
    compare(
        "gitlab-ci",
        ("", "7"),
        state.clone(),
        gitlab_route,
        vec![
            (
                "write new",
                p,
                new("NEW"),
                Some((1, 0)),
                Some(Outcome::Stored),
            ),
            (
                "write new, plain",
                p,
                plain("NEW", "info"),
                Some((1, 0)),
                Some(Outcome::Stored),
            ),
            (
                "too short to mask",
                p,
                set("NEW", "info"),
                None,
                Some(Outcome::NotStored),
            ),
            (
                "over a * value adds an own entry",
                p,
                new("STAR"),
                Some((1, 0)),
                Some(Outcome::Stored),
            ),
            (
                "write existing",
                p,
                new("MASK"),
                Some((1, 1)),
                Some(Outcome::Stored),
            ),
            (
                "an own readable entry is masked",
                p,
                new("OWN"),
                Some((1, 1)),
                Some(Outcome::Stored),
            ),
            (
                "a withheld one is replaced",
                p,
                new("RAW"),
                Some((1, 1)),
                Some(Outcome::Stored),
            ),
            (
                "a plain key where a secret is",
                p,
                plain("MASK", "FAKE_new"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "unset own",
                p,
                unset("OWN"),
                Some((0, 1)),
                Some(Outcome::Deleted),
            ),
            (
                "unset own, the * one stays",
                p,
                unset("TWO"),
                Some((0, 1)),
                Some(Outcome::Deleted),
            ),
            (
                "unset a * value",
                p,
                unset("STAR"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "unset staging's key",
                p,
                unset("STAG"),
                None,
                Some(Outcome::Unchanged),
            ),
        ],
    );
    let grouped = json!({"rows": rows, "group": [{"key": "G"}]});
    compare(
        "gitlab-ci",
        ("", "7"),
        grouped,
        gitlab_route,
        vec![("a group variable stops it", p, new("NEW"), None, None)],
    );
    let unseen = json!({"rows": rows, "group": null});
    let title = "group variables the token may not see stop it";
    compare(
        "gitlab-ci",
        ("", "7"),
        unseen,
        gitlab_route,
        vec![(title, p, new("NEW"), None, None)],
    );
    let scoped =
        |scope: &str| json!({"rows": [gl("W", scope, fake("w"), false, true)], "group": []});
    for (scope, wanted) in [("prod*", None), ("review/*", Some((1, 0)))] {
        compare(
            "gitlab-ci",
            ("", "7"),
            scoped(scope),
            gitlab_route,
            vec![(scope, p, new("W"), wanted, None)],
        );
    }
    let world = world("gitlab-ci", ("", "7", p), state, gitlab_route);
    let plan = world
        .plan(&[new("STAR"), new("OWN"), new("MASK"), unset("STAR")])
        .unwrap();
    assert_eq!(plan.keys[1].notes, [Note::WasReadable]);
    let plan = world.plan(&[new("STAR")]).unwrap();
    assert_eq!(
        (plan.keys[0].action, &plan.keys[0].notes[..]),
        (Action::New, &[Note::SharedStays][..])
    );
    // One place: the write is the move, and nothing is deleted.
    let report = world.run(&[new("OWN")]);
    assert!(report.ok() && world.vendor.writes.get() == 1);
}

#[test]
fn vercel_writes_by_the_ids_its_reads_found() {
    let one = |target: &str| json!([target]);
    let state = json!({"shared": [], "failed": false, "rows": [
        ve("a", "A", one("production"), "encrypted"),
        ve("b", "A", one("preview"), "encrypted"),
        ve("c", "BOTH", json!(["production", "preview"]), "encrypted"),
        ve("d", "S", one("production"), "sensitive"),
        ve("y", "SYS", one("production"), "system"),
        ve("z", "OLD", one("development"), "secret"),
    ]});
    let p = "production";
    let new = |name| set(name, "FAKE_new");
    compare(
        "vercel",
        ("acme", "api"),
        state.clone(),
        vercel_route,
        vec![
            (
                "write new",
                p,
                new("NEW"),
                Some((1, 0)),
                Some(Outcome::Stored),
            ),
            (
                "another environment has it",
                "development",
                new("A"),
                Some((1, 0)),
                Some(Outcome::Stored),
            ),
            (
                "write existing",
                p,
                new("A"),
                Some((1, 1)),
                Some(Outcome::Stored),
            ),
            (
                "write existing sensitive",
                p,
                new("S"),
                Some((1, 1)),
                Some(Outcome::Sent),
            ),
            (
                "two targets: no write",
                "preview",
                new("BOTH"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "two targets: no unset",
                "preview",
                unset("BOTH"),
                None,
                Some(Outcome::NotSent),
            ),
            ("unset", p, unset("A"), Some((0, 1)), Some(Outcome::Deleted)),
            (
                "unset sensitive",
                p,
                unset("S"),
                Some((0, 1)),
                Some(Outcome::Deleted),
            ),
            (
                "a system entry: no write",
                p,
                new("SYS"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "a system entry: no unset",
                p,
                unset("SYS"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "an old secret entry: no write",
                "development",
                new("OLD"),
                None,
                Some(Outcome::NotSent),
            ),
            (
                "an old secret entry: no unset",
                "development",
                unset("OLD"),
                None,
                Some(Outcome::NotSent),
            ),
        ],
    );
    let with = |field: &str, value: Value| {
        let mut state = state.clone();
        state[field] = value;
        state
    };
    let shared = with("shared", json!([{"key": "T"}]));
    let title = "a team shared variable stops it";
    compare(
        "vercel",
        ("acme", "api"),
        shared,
        vercel_route,
        vec![(title, p, new("NEW"), None, None)],
    );
    let failed = with("failed", true.into());
    let title = "a 201 that failed";
    let not = Some(Outcome::NotStored);
    compare(
        "vercel",
        ("acme", "api"),
        failed,
        vercel_route,
        vec![(title, p, new("NEW"), None, not)],
    );
    let entry = |kind: &str, target: &str, field: &str, value: Value| {
        let mut row = ve("e", "ODD", one(target), kind);
        row[field] = value;
        json!({"shared": [], "failed": false, "rows": [ve("a", "A", one(p), "encrypted"), row]})
    };
    let branch = |kind| entry(kind, "preview", "gitBranch", "x".into());
    let custom = |kind| entry(kind, p, "customEnvironmentIds", json!(["env_1"]));
    for (title, state, environment, change, wanted) in [
        (
            "a branch entry",
            branch("encrypted"),
            "preview",
            new("ODD"),
            None,
        ),
        (
            "a secret branch entry",
            branch("sensitive"),
            "preview",
            new("ODD"),
            None,
        ),
        (
            "a branch entry, another key",
            branch("encrypted"),
            "preview",
            new("NEW"),
            None,
        ),
        (
            "a system branch entry",
            branch("system"),
            "preview",
            new("ODD"),
            None,
        ),
        (
            "a branch entry elsewhere",
            branch("encrypted"),
            p,
            new("NEW"),
            Some((1, 0)),
        ),
        (
            "a custom environment shares it",
            custom("encrypted"),
            p,
            unset("ODD"),
            None,
        ),
        (
            "the same, a system entry",
            custom("system"),
            p,
            unset("ODD"),
            None,
        ),
    ] {
        let row = vec![(title, environment, change, wanted, None)];
        compare("vercel", ("acme", "api"), state, vercel_route, row);
    }
}

// ---------- Supabase: a project for each environment, and names without values

/// `{"projects": [..], ref: {name: value}}`
fn supabase_route(state: &mut Value, line: &Line) -> (u16, Value) {
    if line.path == ["v1", "projects"] {
        return (200, state["projects"].clone());
    }
    let here = state[&line.path[2]].as_object_mut().unwrap();
    match line.verb {
        "GET" => {
            let row = |name| json!({"name": name, "value": "digest"});
            (200, here.keys().map(row).collect())
        }
        "POST" => {
            let rows = line.body.as_array().unwrap();
            let name = |row: &Value| row["name"].as_str().unwrap().to_string();
            if rows.iter().any(|row| name(row).starts_with("SUPABASE_")) {
                return (400, json!({"message": "FAKE_echo"}));
            }
            for row in rows {
                here.insert(name(row), row["value"].clone());
            }
            (201, Value::Null)
        }
        _ => {
            for name in line.body.as_array().unwrap() {
                here.remove(name.as_str().unwrap());
            }
            (200, Value::Null)
        }
    }
}

#[test]
fn supabase_writes_to_the_one_project_of_that_name() {
    let project = |name: &str, org: &str, id: &str| json!({"name": name, "organization_slug": org, "ref": id});
    let state = json!({
        "projects": [
            project("api production", "acme", "prod"),
            project("api production", "other", "theirs"),
            project("api-eu production", "acme", "eu"),
            project("api eu-production", "acme", "twin"),
            project("api two", "acme", "one"),
            project("api two", "acme", "two"),
            project("api-hyphen", "acme", "hyphen"),
        ],
        "prod": {"A": "FAKE_a", "B": "FAKE_b"},
        "theirs": {"A": "FAKE_o"}, "eu": {}, "twin": {}, "one": {}, "two": {}, "hyphen": {},
    });
    let at = |environment| {
        let at = ("acme", "api", environment);
        world("supabase", at, state.clone(), supabase_route)
    };
    let new = |name| set(name, "FAKE_new");

    let world = at("production");
    let report = world.run(&[new("A"), new("NEW"), unset("B")]);
    assert!(report.ok(), "{report:?}");
    // The value never comes back, so it is not said to be stored.
    let wants = [Outcome::Sent, Outcome::Sent, Outcome::Deleted];
    assert_eq!(outcomes(&report), wants);
    let mut after = state.clone();
    after["prod"] = json!({"A": "FAKE_new", "NEW": "FAKE_new"});
    assert_eq!(world.state(), after);

    let world = at("eu-production");
    assert!(world.run(&[new("A")]).ok());
    let mut after = state.clone();
    after["twin"] = json!({"A": "FAKE_new"});
    assert_eq!(world.state(), after);

    let world = at("production");
    let report = world.run(&[new("A"), new("SUPABASE_URL")]);
    assert!(!report.ok());
    assert_eq!(world.state(), state);

    for environment in ["two", "hyphen", "preview"] {
        let world = at(environment);
        assert!(world.plan(&[new("A")]).is_err(), "{environment}");
        assert_eq!(world.state(), state);
    }
}

// ---------- Cloudflare: one place with two types, and a list penv only reads

/// Workers: `{name: {"type": .., "text": ..}}`. Pages keeps the same.
fn cloudflare_route(state: &mut Value, line: &Line) -> (u16, Value) {
    let path: Vec<_> = line.path[4..].iter().map(String::as_str).collect();
    let keys = state.as_object_mut().unwrap();
    match (line.verb, path.as_slice()) {
        ("GET", ["workers", ..]) => {
            let all = keys.iter().map(|(name, key)| {
                let mut key = key.clone();
                key["name"] = name.clone().into();
                key
            });
            (
                200,
                json!({"result": {"bindings": all.collect::<Vec<_>>()}}),
            )
        }
        ("PATCH", ["workers", ..]) => {
            keys.extend(line.body["secrets"].as_object().unwrap().clone());
            (200, json!({}))
        }
        ("GET", ["pages", ..]) => (
            200,
            json!({"result": {"deployment_configs": {"production": {"env_vars": keys}}}}),
        ),
        ("PATCH", ["pages", ..]) => {
            let vars = &line.body["deployment_configs"]["production"]["env_vars"];
            for (name, key) in vars.as_object().unwrap() {
                if key.is_null() {
                    keys.remove(name);
                } else {
                    keys.insert(name.clone(), key.clone());
                }
            }
            (200, json!({}))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_store_penv_only_reads_is_never_written_around() {
    let state = json!({
        "DB": {"type": "d1"},
        "LOG": {"type": "plain_text", "text": "info"},
        "S": {"type": "secret_text"},
    });
    let world = world(
        "cloudflare.workers",
        ("acme", "api", "production"),
        state,
        cloudflare_route,
    );
    let changes = [
        set("DB", "FAKE_x"),
        set("LOG", "FAKE_x"),
        plain("LOG2", "x"),
        unset("LOG"),
    ];
    let plan = world.plan(&changes[..3]).unwrap();
    assert_eq!(
        refusals(&plan),
        [Some("name_taken"), Some("read_only"), None]
    );
    assert_eq!(plan.keys[2].store, Some(StoreType::Secrets));
    assert_eq!(
        refusals(&world.plan(&changes[3..]).unwrap()),
        [Some("read_only")]
    );
    // A plain key that is there stays as its config file has it, and stops nothing.
    let changes = [
        plain("LOG", "debug"),
        set("S", "FAKE_new"),
        plain("NEW", "x"),
    ];
    let plan = world.plan(&changes).unwrap();
    assert_eq!(
        actions(&plan),
        [Action::LeftAlone, Action::Replace, Action::New]
    );
    let report = world.apply(&plan);
    assert_eq!(
        outcomes(&report),
        [Outcome::Unchanged, Outcome::Sent, Outcome::Sent]
    );
    assert_eq!(world.state()["LOG"]["text"], "info");
    assert_eq!(world.sent().len(), 3, "one list, one write, one list");
}

#[test]
fn two_stores_in_one_place_take_one_write_each_and_a_move_no_delete() {
    let state = json!({
        "KEY": {"type": "plain_text", "value": "FAKE_old"},
        "LOG": {"type": "plain_text", "value": "info"},
        "S": {"type": "secret_text"},
        "GONE": {"type": "secret_text"},
    });
    let world = world(
        "cloudflare.pages",
        ("acme", "api", "production"),
        state,
        cloudflare_route,
    );
    let changes = [set("KEY", "FAKE_new"), plain("LOG", "debug"), unset("GONE")];
    let report = world.run(&changes);
    assert_eq!(
        outcomes(&report),
        [Outcome::Sent, Outcome::Stored, Outcome::Deleted]
    );
    assert_eq!(world.vendor.writes.get(), 3);
    assert_eq!(
        world.state(),
        json!({
            "KEY": {"type": "secret_text", "value": "FAKE_new"},
            "LOG": {"type": "plain_text", "value": "debug"},
            "S": {"type": "secret_text"},
        })
    );
    let plan = world.plan_again(&[plain("KEY", "x")]);
    assert_eq!(refusals(&plan), [Some("is_secret")]);
}

impl World {
    /// A plan after this world was written to.
    fn plan_again(&self, changes: &[Change]) -> Plan {
        self.provider.plan(&self.ask(), changes).unwrap()
    }
}

// ---------- What no file above has

const HEAD: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"
"#;

/// `{"data": {KEY: base64}, "version": n, "deployed": n}`
fn acme_route(state: &mut Value, line: &Line) -> (u16, Value) {
    match (line.verb, line.path[0].as_str()) {
        ("GET", _) => (200, state.clone()),
        ("POST", "deploy") => {
            state["deployed"] = (state["deployed"].as_i64().unwrap() + 1).into();
            (204, Value::Null)
        }
        ("POST", "make") => {
            state["data"][line.path[3].as_str()] = Value::Null;
            (201, json!({}))
        }
        ("PUT", "one") => {
            state["data"][line.path[3].as_str()] = line.body["v"].clone();
            (200, json!({}))
        }
        ("PUT", _) => {
            assert_eq!(line.body["version"], state["version"]);
            state["data"] = line.body["data"].clone();
            (200, json!({}))
        }
        (_, name) => panic!("{name}"),
    }
}

fn acme(more: &str, state: Value) -> World {
    let read = r#"
[[Read]]
Request = "GET /list/{{ project }}/{{ environment }}"
VariablesAt = "/data/*"
DecodeValue = "base64"
NextPage = "none"
"#;
    let toml = format!("{HEAD}{read}{more}");
    world_of(
        "acme",
        None,
        &toml,
        ("", "api", "production"),
        state,
        acme_route,
    )
}

const STEPS: &str = r#"
[[Write]]
OnlyIf = "variable_missing"
Request = "POST /make/{{ project }}/{{ environment }}/{{ name }}"

[[Write]]
Request = "PUT /one/{{ project }}/{{ environment }}/{{ name }}"
Body = { v = "{{ value }}" }

[[Write]]
Request = "POST /deploy/{{ project }}/{{ environment }}"

[[Unset]]
Request = "PUT /one/{{ project }}/{{ environment }}/{{ name }}"
Body = { v = "{{ null }}" }
"#;

#[test]
fn steps_run_in_order_for_one_key_then_the_next_and_what_closes_them_once() {
    let state = || json!({"data": {"A": b64::encode(b"FAKE_a")}, "version": 1, "deployed": 0});
    let changes = [set("A", "FAKE_new"), set("B", "FAKE_b"), set("C", "FAKE_c")];
    // A value is encoded because the vendor's list is, unless the file does it.
    for steps in [
        STEPS.to_string(),
        STEPS.replace("{{ value }}", "{{ value | base64 }}"),
    ] {
        let world = acme(&steps, state());
        let report = world.run(&changes);
        assert!(report.ok(), "{report:?}");
        assert_eq!(world.state()["data"]["B"], b64::encode(b"FAKE_b"));
        assert_eq!(world.state()["deployed"], 1);
        let sent: Vec<_> = world
            .sent()
            .iter()
            .map(|s| s.replace("/api/production", ""))
            .collect();
        let writes = [
            "PUT /one/A",
            "POST /make/B",
            "PUT /one/B",
            "POST /make/C",
            "PUT /one/C",
            "POST /deploy",
        ];
        assert_eq!(sent[1..7], writes);
    }
    // B is made and gets no value; C is not begun; nothing is deployed.
    let world = acme(STEPS, state());
    world.goes(3, Goes::Answers(400, json!({})));
    let report = world.run(&changes);
    assert_eq!(
        outcomes(&report),
        [Outcome::Stored, Outcome::NotStored, Outcome::NotSent]
    );
    assert_eq!(world.state()["deployed"], 0);
}

#[test]
fn each_member_of_a_document_keeps_the_encoding_of_the_list() {
    let steps = r#"
[[Write]]
Request = "GET /list/{{ project }}/{{ environment }}"
Capture = { document = "/data", version = "/version" }

[[Write]]
Request = "PUT /doc/{{ project }}/{{ environment }}"
Body = { data = "{{ document }}", version = "{{ version }}" }
"#;
    let state =
        json!({"data": {"A": b64::encode(b"FAKE_a"), "B": b64::encode(b"FAKE_b")}, "version": 1});
    let world = acme(steps, state);
    let report = world.run(&[set("A", "FAKE_new"), unset("B")]);
    assert_eq!(
        outcomes(&report),
        [Outcome::Stored, Outcome::Deleted],
        "{report:?}"
    );
    assert_eq!(
        world.state()["data"],
        json!({"A": b64::encode(b"FAKE_new")})
    );
}

#[test]
fn a_provider_that_only_reads_says_so_without_a_request() {
    let world = acme("", json!({}));
    let fault = world.plan(&[set("A", "FAKE_a")]).unwrap_err();
    assert_eq!(
        (fault.kind.exit(), fault.words.unwrap().code),
        (3, "read_only")
    );
    assert!(world.sent().is_empty());
}

#[test]
fn a_lone_store_of_variables_takes_no_secret() {
    let toml = format!(
        "{HEAD}{}",
        r#"
[[Store]]
Type = "variables"

[[Store.Read]]
Request = "GET /list/{{ project }}/{{ environment }}"
VariablesAt = "/data/*"
NextPage = "none"

[[Store.Write]]
Request = "PUT /one/{{ project }}/{{ environment }}/{{ name }}"
Body = { v = "{{ value }}" }

[[Store.Unset]]
Request = "DELETE /one/{{ project }}/{{ environment }}/{{ name }}"
"#
    );
    let state = json!({"data": {}});
    let world = world_of(
        "acme",
        None,
        &toml,
        ("", "api", "production"),
        state,
        acme_route,
    );
    let plan = world.plan(&[set("A", "FAKE_a"), plain("B", "x")]).unwrap();
    assert_eq!(refusals(&plan), [Some("no_store"), None]);
    assert!(plan.keys[1].notes.is_empty());
}

#[test]
fn a_move_deletes_the_readable_copy_only_once_the_secret_is_listed() {
    // GitHub says yes, and keeps nothing.
    let world = github(json!({}), json!({"KEY": "FAKE_old"}));
    world.goes(1, Goes::Answers(201, json!({})));
    let report = world.run(&[set("KEY", "FAKE_new")]);
    assert_eq!(world.state()["variables"], json!({"KEY": "FAKE_old"}));
    assert_eq!(
        writes(&world),
        ["GET /secrets/public-key", "PUT /secrets/KEY"]
    );
    assert_eq!(outcomes(&report), [Outcome::Unknown], "{report:?}");
    assert!(!report.ok() && report.exit() > 0);
    let said = message(&report);
    assert!(
        said.contains("KEY") && said.contains("not deleted"),
        "{said}"
    );
}

/// A name in the list proves nothing when it was there before.
#[test]
fn a_move_onto_a_secret_that_was_there_keeps_the_readable_copy() {
    let copy = json!({"KEY": "FAKE_current"});
    let start = || github(json!({"KEY": "FAKE_stale"}), copy.clone());
    let title = "GitHub Actions had this secret before and never shows its value";
    for number in 0..3 {
        let world = start();
        let plan = world.plan(&[set("KEY", "FAKE_new")]).unwrap();
        // The vendor says yes, and keeps the old one.
        if number == 0 {
            world.goes(1, Goes::Answers(201, json!({})));
        }
        // The read after gets no answer: the lists again, the key, the PUT, then it.
        if number == 1 {
            let read = world.sent().len() + 3;
            world.vendor.any.borrow_mut().insert(read, Goes::Never);
        }
        assert_eq!(plan.keys[0].notes, [Note::CopyStays]);
        let report = world.apply(&plan);
        assert_eq!(world.state()["variables"], copy);
        assert_eq!(
            writes(&world),
            ["GET /secrets/public-key", "PUT /secrets/KEY"]
        );
        assert_eq!(outcomes(&report), [Outcome::StillReadable], "{report:?}");
        assert!(notes(&report)[0].unwrap().starts_with(title), "{report:?}");
        assert!(report.exit() > 0);
    }
    // With the copy gone it is a write like any other.
    let world = github(json!({"KEY": "FAKE_stale"}), json!({}));
    assert_eq!(
        outcomes(&world.run(&[set("KEY", "FAKE_new")])),
        [Outcome::Sent]
    );
}

#[test]
fn a_refusal_is_not_stored_and_silence_is_unknown_whatever_the_read_after_does() {
    let old = || json!({"A": "FAKE_old"});
    let change = [set("A", "FAKE_new")];
    for (status, before, wanted) in [
        (400, json!({}), Outcome::NotStored),
        (403, json!({}), Outcome::NotStored),
        (403, old(), Outcome::NotStored),
        (504, json!({}), Outcome::Unknown),
        (504, old(), Outcome::NotStored),
    ] {
        // List, POST, list.
        for read in [
            None,
            Some(Goes::Answers(500, Value::Null)),
            Some(Goes::Never),
        ] {
            let failed = read.is_some();
            let world = doppler(before.clone());
            world.goes(1, Goes::Answers(status, json!({})));
            if let Some(goes) = read {
                world.vendor.any.borrow_mut().insert(3, goes);
            }
            let report = world.run(&change);
            let wanted = match status {
                504 if failed => Outcome::Unknown,
                _ => wanted,
            };
            assert_eq!(outcomes(&report), [wanted], "{status} {before}");
            // The write's own fault, not the read's.
            let fault = report.fault.as_ref().unwrap();
            assert_eq!(fault.status, Some(status));
            let hint = &fault.words.as_ref().unwrap().fix;
            assert_eq!(hint.starts_with("Ask the user"), status == 403, "{hint}");
        }
    }
    // A delete that is refused deleted nothing.
    let world = doppler(old());
    world.goes(1, Goes::Answers(403, json!({})));
    world.vendor.any.borrow_mut().insert(3, Goes::Never);
    let report = world.run(&[unset("A")]);
    assert_eq!(outcomes(&report), [Outcome::NotDeleted]);
    // One step went through before the refusal: nobody knows what is there.
    let world = acme(STEPS, json!({"data": {}, "version": 1, "deployed": 0}));
    world.goes(2, Goes::Answers(400, json!({})));
    // List, make, PUT, list.
    world.vendor.any.borrow_mut().insert(4, Goes::Never);
    assert_eq!(outcomes(&world.run(&change)), [Outcome::Unknown]);
}

#[test]
fn a_document_with_a_member_written_twice_is_left_alone() {
    fn twice(_: &mut Value, line: &Line) -> (u16, Value) {
        assert_eq!(line.verb, "GET");
        let raw = r#"raw:{"data":{"data":{"A":"FAKE_a","B":"FAKE_x","B":"FAKE_y"},"metadata":{"version":1}}}"#;
        (200, raw.into())
    }
    let at = ("secret", "api", "production");
    let vault = definition("vault");
    let world = world_of("vault", None, &vault, at, Value::Null, twice);
    let fault = world.plan(&[set("A", "FAKE_new")]).unwrap_err();
    assert!(fault.words.unwrap().message.contains("twice"));

    // It came to be so after the plan.
    fn later(state: &mut Value, line: &Line) -> (u16, Value) {
        if state["asked"].is_null() {
            state["asked"] = true.into();
            return (
                200,
                json!({"data": {"data": {"A": "FAKE_a"}, "metadata": {"version": 1}}}),
            );
        }
        twice(state, line)
    }
    let world = world_of("vault", None, &vault, at, json!({}), later);
    let report = world.run(&[set("A", "FAKE_new")]);
    assert_eq!(outcomes(&report), [Outcome::NotSent]);
    assert!(message(&report).contains("twice"));
}

#[test]
fn another_kind_of_thing_in_the_same_place_is_not_written_over() {
    fn route(_: &mut Value, line: &Line) -> (u16, Value) {
        assert_eq!(line.verb, "GET");
        (
            200,
            json!([
                {"n": "CERT", "v": "FAKE_c", "env": "production", "type": "file"},
                {"n": "ELSE", "v": "FAKE_e", "env": "staging", "type": "file"},
            ]),
        )
    }
    let toml = format!(
        r#"{HEAD}
[[Read]]
Request = "GET /s/{{{{ project }}}}"
VariablesAt = "/*"
NameAt = "/n"
ValueAt = "/v"
KeepIf = {{ "/env" = "{{{{ environment }}}}", "/type" = "env" }}
NextPage = "none"

[[Write]]
Request = "PUT /s/{{{{ project }}}}/{{{{ environment }}}}/{{{{ name }}}}"
Body = {{ v = "{{{{ value }}}}" }}

[[Unset]]
Request = "DELETE /s/{{{{ project }}}}/{{{{ environment }}}}/{{{{ name }}}}"
"#
    );
    let at = ("", "api", "production");
    let world = world_of("acme", None, &toml, at, Value::Null, route);
    let plan = world.plan(&[set("CERT", "FAKE_x"), set("ELSE", "FAKE_x")]);
    assert_eq!(refusals(&plan.unwrap()), [Some("name_taken"), None]);
}

fn notes(report: &Report) -> Vec<Option<&str>> {
    report.keys.iter().map(|key| key.note.as_deref()).collect()
}

const LAGS: &str = "accepted by Doppler, not visible yet: check there before running again";

#[test]
fn a_yes_the_list_does_not_show_yet_is_unknown_and_never_not_stored() {
    let taken = || Goes::Answers(200, json!({}));
    // Not listed yet.
    let world = doppler(json!({}));
    world.goes(1, taken());
    let report = world.run(&[set("A", "FAKE_a")]);
    assert_eq!(outcomes(&report), [Outcome::Unknown]);
    assert_eq!(notes(&report), [Some(LAGS)]);
    assert_eq!((kind(&report), report.exit()), (None, 1));

    // Listed with no value, before and after or only after.
    for before in [Value::Null, "FAKE_old".into()] {
        let world = doppler(json!({"A": before}));
        let hides = |state: &mut Value| state["A"] = Value::Null;
        let plan = world.plan(&[set("A", "FAKE_a")]).unwrap();
        // List, POST, list.
        world.vendor.sent.borrow_mut().clear();
        let any = &world.vendor.any;
        any.borrow_mut().insert(3, Goes::After(Box::new(hides)));
        let report = world.provider.apply(&world.ask(), &plan);
        assert_eq!(outcomes(&report), [Outcome::Unknown]);
        assert_eq!(notes(&report), [Some(LAGS)]);
    }

    // The old value is still there: that is an answer.
    let world = doppler(json!({"A": "FAKE_old"}));
    world.goes(1, taken());
    let report = world.run(&[set("A", "FAKE_a")]);
    assert_eq!(outcomes(&report), [Outcome::NotStored]);
    // So is a refusal.
    let world = doppler(json!({}));
    world.goes(1, Goes::Answers(403, json!({})));
    let report = world.run(&[set("A", "FAKE_a")]);
    assert_eq!(outcomes(&report), [Outcome::NotStored]);
    assert_eq!(notes(&report), [None]);
}

#[test]
fn a_name_the_vendor_puts_in_capitals_is_said_and_is_no_success() {
    fn capitals(state: &mut Value, line: &Line) -> (u16, Value) {
        let answer = doppler_route(state, line);
        let keys = std::mem::take(state.as_object_mut().unwrap()).into_iter();
        *state = Value::Object(keys.map(|(k, v)| (k.to_uppercase(), v)).collect());
        answer
    }
    fn github_capitals(state: &mut Value, line: &Line) -> (u16, Value) {
        let answer = github_route(state, line);
        let keys = std::mem::take(state["secrets"].as_object_mut().unwrap()).into_iter();
        state["secrets"] = Value::Object(keys.map(|(k, v)| (k.to_uppercase(), v)).collect());
        answer
    }
    let read_back = world("doppler", ("", "api", "production"), json!({}), capitals);
    let write_only = world(
        "github-actions",
        ("acme", "api", "production"),
        json!({"secrets": {}, "variables": {}}),
        github_capitals,
    );
    for (world, title) in [(read_back, "Doppler"), (write_only, "GitHub Actions")] {
        let report = world.run(&[set("db_url", "FAKE_url")]);
        assert_eq!(outcomes(&report), [Outcome::Renamed]);
        let said = format!("{title} keeps it as DB_URL");
        assert_eq!(notes(&report), [Some(said.as_str())]);
        assert_eq!((kind(&report), report.exit()), (None, 1));
    }
}

#[test]
fn a_plan_names_what_is_there_and_not_read() {
    let state = json!({
        "FLAGS": {"type": "json"},
        "LOG": {"type": "plain_text", "text": "info"},
        "S": {"type": "secret_text"},
    });
    let at = ("acme", "api", "production");
    let world = world("cloudflare.workers", at, state, cloudflare_route);
    let plan = world.plan(&[set("S", "FAKE_new")]).unwrap();
    assert_eq!(
        (plan.other_kind, plan.stays),
        (vec!["FLAGS".to_string()], vec!["LOG".to_string()])
    );
}
