//! Replays a folder's cases against the engine, in memory. No network, no
//! environment, no clock, and no planted value in what it returns.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::rc::Rc;

use penv_cloud::api::encode_segment;
use penv_cloud::b64;
use penv_cloud::{Address, EnvBody, Fetched, sha256_hex};
use serde::Serialize;
use serde_json::{Value, json};

use crate::case::{Case, Exchange, Expect, Form, Planted};
use crate::diagnostic::{Diagnostic, Position};
use crate::engine::Interpreter;
use crate::folder::Folder;
use crate::pointer::{Path, locate};
use crate::provider::{
    Ask, Fault, Host, Kind, Provider, Request, Response, Transport, Unreachable,
};
use crate::sigv4;
use crate::spec::{self, Spec};
use crate::template::{Template, decode, encode_literal};

const NOW: u64 = 1_440_938_160;
const EXPECT_READ: &str = "values";

/// The cases every folder has, and the outcomes each may expect. Vendors such as
/// Vault answer 403 for a bad token, so `auth_refused` may be `denied`.
const REQUIRED: [(&str, &[&str]); 4] = [
    ("read", &[EXPECT_READ]),
    ("auth_refused", &["auth", "denied"]),
    ("env_refused", &["denied", "not_found"]),
    ("unknown_address", &["not_found", "denied"]),
];

/// Required when provider.toml uses `next` or `partial`.
const PAGED: (&str, &[&str]) = ("paged", &[EXPECT_READ]);
const PARTIAL: (&str, &[&str]) = (
    "partial",
    &[
        "auth",
        "denied",
        "not_found",
        "rate_limited",
        "unavailable",
        "invalid_response",
    ],
);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub provider: String,
    pub ok: bool,
    /// The files under `cases/`.
    pub cases: Count,
    /// The rules every provider is held to, with no file of their own.
    pub checks: Count,
    pub diagnostics: Vec<Diagnostic>,
    pub missing: Vec<String>,
    /// Cases with no vendor page behind them.
    pub assumed: Vec<String>,
    /// Always false: a replay proves the folder matches the documentation only.
    pub live: bool,
    pub next: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    pub passed: usize,
    pub failed: usize,
}

/// Every case and built-in check, with values minted for this run.
pub fn run(folder: &Folder) -> Report {
    run_with(folder, RandomState::new().build_hasher().finish())
}

/// The same report for the same folder, whatever the seed.
pub fn run_with(folder: &Folder, seed: u64) -> Report {
    let mut found = Vec::new();
    let mut cases = BTreeMap::new();
    let mut broken = Vec::new();
    for (path, text) in &folder.files {
        let name = path
            .strip_prefix("cases/")
            .and_then(|name| name.strip_suffix(".toml"))
            .filter(|name| !name.contains('/'));
        match name {
            Some(name) => match Case::parse(path, text) {
                Ok(case) => {
                    cases.insert(name.to_string(), case);
                }
                Err(errors) => {
                    found.extend(errors.into_iter().map(|d| d.case(name)));
                    broken.push(name.to_string());
                }
            },
            None if path == spec::FILE => {}
            None => found.push(Diagnostic::new(
                path,
                Position::START,
                "unexpected_file",
                "A provider is provider.toml and cases/*.toml. penv runs nothing else.",
                "Remove this file.",
            )),
        }
    }

    let spec = match folder.file(spec::FILE) {
        Some(text) => Spec::parse(&folder.slug, text),
        None => Err(vec![Diagnostic::new(
            spec::FILE,
            Position::START,
            "field_missing",
            "provider.toml is missing.",
            "Write it beside cases/.",
        )]),
    };
    let mut counts = [Count::default(), Count::default()];
    counts[0].failed = broken.len();
    let mut required: Vec<&str> = REQUIRED.iter().map(|(name, _)| *name).collect();
    match spec {
        Err(errors) => {
            // The definition comes first: no case means anything until it loads.
            found.splice(0..0, errors);
        }
        Ok(spec) => {
            if spec.reads.iter().any(|read| read.next.is_some()) {
                required.push(PAGED.0);
            }
            if spec.reads.iter().any(|read| read.partial.is_some()) {
                required.push(PARTIAL.0);
            }
            let runner = Runner::new(&spec, &cases, seed);
            // The plain read explains most other failures.
            let mut order: Vec<_> = cases.iter().collect();
            order.sort_by_key(|(name, _)| *name != "read");
            let results = order
                .into_iter()
                .map(|(name, case)| (0, runner.case(name, case)));
            let checks = runner.built_in().into_iter().map(|check| (1, check));
            for (which, result) in results.chain(checks) {
                if result.is_empty() {
                    counts[which].passed += 1;
                } else {
                    counts[which].failed += 1;
                }
                for diagnostic in result {
                    let same = |d: &Diagnostic| {
                        (&d.file, d.at, d.code, &d.message)
                            == (
                                &diagnostic.file,
                                diagnostic.at,
                                diagnostic.code,
                                &diagnostic.message,
                            )
                    };
                    if !found.iter().any(same) {
                        found.push(diagnostic);
                    }
                }
            }
        }
    }

    let missing: Vec<String> = required
        .into_iter()
        .filter(|name| !cases.contains_key(*name) && !broken.iter().any(|b| b == name))
        .map(str::to_string)
        .collect();
    let next = match (found.first(), missing.first()) {
        (Some(first), _) => format!(
            "Fix {}:{}, then run the test again.",
            first.file, first.at.line
        ),
        (None, Some(name)) => format!("Write cases/{name}.toml, then run the test again."),
        (None, None) => {
            "Run the four commands in AGENTS.md. No real account has been read: report live as false."
                .into()
        }
    };
    Report {
        provider: folder.slug.clone(),
        ok: found.is_empty() && missing.is_empty(),
        cases: counts[0],
        checks: counts[1],
        diagnostics: found,
        missing,
        assumed: cases
            .iter()
            .filter(|(_, case)| case.source.is_none())
            .map(|(name, _)| name.clone())
            .collect(),
        live: false,
        next,
    }
}

/// The values of one run, and the only way back from a value to its placeholder.
struct Canaries {
    values: BTreeMap<Planted, String>,
    secret: BTreeSet<Planted>,
}

impl Canaries {
    fn new(spec: &Spec, cases: &BTreeMap<String, Case>, seed: u64) -> Canaries {
        let core = |planted: &Planted| {
            let hash = sha256_hex(format!("{seed}{}", planted.placeholder()).as_bytes());
            format!("c{}", &hash[..20])
        };
        let mut values = BTreeMap::new();
        let mut secret = BTreeSet::new();
        for planted in cases.values().flat_map(Case::planted) {
            // What a naive parser, template or shell gets wrong.
            values.insert(planted.clone(), format!("{}\"\n$x\\y'", core(&planted)));
            secret.insert(planted);
        }
        for var in &spec.credentials {
            let planted = Planted::Fake(var.name.clone());
            values.insert(planted.clone(), format!("{}\"$x'", core(&planted)));
            secret.insert(planted);
        }
        for var in &spec.settings {
            let planted = Planted::Fake(var.name.clone());
            let core = core(&planted);
            let value = if spec.url_setting() == Some(&var.name) {
                format!("https://{core}.example")
            } else {
                core
            };
            secret.remove(&planted);
            values.insert(planted, value);
        }
        Canaries { values, secret }
    }

    fn of(&self, planted: &Planted) -> &str {
        self.values.get(planted).map_or("", String::as_str)
    }

    fn env(&self, spec: &Spec) -> BTreeMap<String, String> {
        spec.credentials
            .iter()
            .chain(&spec.settings)
            .map(|var| {
                let value = self.of(&Planted::Fake(var.name.clone()));
                (var.env.clone(), value.to_string())
            })
            .collect()
    }

    /// The part of a value that survives any escaping or cutting.
    fn core(value: &str) -> &str {
        let value = value.strip_prefix("https://").unwrap_or(value);
        value.get(..21).unwrap_or(value)
    }

    fn planted_in(&self, text: &str) -> Option<&Planted> {
        let hit = |(_, value): &(&Planted, &String)| holds(text, Canaries::core(value));
        self.values.iter().find(hit).map(|(planted, _)| planted)
    }

    fn leaked(&self, text: &str) -> bool {
        let mut secret = self.secret.iter();
        secret.any(|planted| {
            let value = self.of(planted);
            text.contains(Canaries::core(value)) || text.contains(&b64::encode(value.as_bytes()))
        })
    }

    /// `text` with every value turned back into its placeholder.
    fn hide(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (planted, value) in &self.values {
            let name = planted.placeholder();
            for form in [
                value.clone(),
                escaped(&escaped(value)),
                escaped(value),
                encode_segment(value),
                b64::encode(value.as_bytes()),
                Canaries::core(value).to_string(),
            ] {
                out = out.replace(&form, &name);
            }
        }
        out
    }

    fn render(&self, template: &Template, escape: impl Fn(&str) -> String) -> String {
        let rendered = template.render(str::to_string, |name| {
            let (planted, form) = Planted::parse(name).ok_or(())?;
            let value = planted.first().map_or("", |planted| self.of(planted));
            Ok::<_, ()>(match form {
                Form::Text => escape(value),
                Form::Json => escape(&escape(value)),
                Form::Base64 => b64::encode(value.as_bytes()),
                Form::ObjectBase64 => {
                    let object = planted
                        .iter()
                        .map(|p| (p.key().to_string(), self.of(p).into()));
                    let object = Value::Object(object.collect());
                    b64::encode(object.to_string().as_bytes())
                }
            })
        });
        rendered.unwrap_or_default()
    }
}

/// `text` as it is written inside a JSON string.
fn escaped(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

/// Whether `text` has `core` in it, as it is or in base64.
fn holds(text: &str, core: &str) -> bool {
    let decoded = || b64::decode(text).and_then(|bytes| String::from_utf8(bytes).ok());
    text.contains(core) || decoded().is_some_and(|text| text.contains(core))
}

/// Answers each request with the next recorded exchange, and remembers both.
struct Replay {
    answers: Vec<Response>,
    sent: RefCell<Vec<Request>>,
}

impl Replay {
    fn new(answers: Vec<Response>) -> Rc<Replay> {
        Rc::new(Replay {
            answers,
            sent: RefCell::default(),
        })
    }
}

impl Transport for Replay {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let mut sent = self.sent.borrow_mut();
        sent.push(Request {
            step: request.step,
            method: request.method,
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        });
        self.answers.get(sent.len() - 1).cloned().ok_or(Unreachable)
    }
}

struct Runner<'a> {
    spec: &'a Spec,
    canaries: Canaries,
}

impl<'a> Runner<'a> {
    fn new(spec: &'a Spec, cases: &BTreeMap<String, Case>, seed: u64) -> Runner<'a> {
        Runner {
            spec,
            canaries: Canaries::new(spec, cases, seed),
        }
    }

    fn read(&self, at: &Address, host: Host) -> Result<EnvBody, Fault> {
        let provider = Interpreter::new(self.spec.clone(), host);
        let ask = Ask {
            at,
            environment: &at.environment,
            etag: None,
            now: NOW,
        };
        match provider.read(&ask)? {
            Fetched::Body { body, .. } => Ok(body),
            Fetched::NotModified => Ok(EnvBody::default()),
        }
    }

    fn host(&self, transport: Rc<Replay>) -> Host {
        Host {
            url: None,
            env: Rc::new(self.canaries.env(self.spec)),
            withheld: false,
            transport,
        }
    }

    fn in_spec(&self, field: &str, code: &'static str, message: String, fix: String) -> Diagnostic {
        Diagnostic::new(
            spec::FILE,
            self.spec.position(field),
            code,
            self.canaries.hide(&message),
            fix,
        )
    }

    fn case(&self, name: &str, case: &Case) -> Vec<Diagnostic> {
        let file = format!("cases/{name}.toml");
        let mut found = Vec::new();
        let expected = match &case.expect {
            Expect::Values { .. } => EXPECT_READ,
            Expect::Outcome(kind) => kind.word(),
        };
        let known = [PAGED, PARTIAL];
        let mut known = REQUIRED.iter().chain(&known);
        let allowed = known.find(|(required, _)| *required == name);
        if let Some((_, allowed)) = allowed.filter(|(_, allowed)| !allowed.contains(&expected)) {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                format!("{name} expects {expected}."),
                format!("{name} expects one of: {}.", allowed.join(", ")),
            ));
        }
        let empty = matches!(&case.expect, Expect::Values { values, .. } if values.is_empty());
        if name == "read" && empty {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                "read expects no value, so nothing proves one is found.",
                "Write values = [\"KEY\"], with {{ fake.KEY }} in a response.",
            ));
        }
        if name == PARTIAL.0 && case.exchanges.last().is_none_or(|e| e.status != 200) {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                "partial does not end in a 200, so nothing proves a good status can fail.",
                "Record the 200 that carries the vendor's per-key errors.",
            ));
        }

        let answers: Vec<_> = case
            .exchanges
            .iter()
            .map(|exchange| Response {
                status: exchange.status,
                headers: Vec::new(),
                body: self
                    .canaries
                    .render(&exchange.response, escaped)
                    .into_bytes(),
            })
            .collect();
        let bodies: Vec<Value> = answers
            .iter()
            .map(|answer| serde_json::from_slice(&answer.body).unwrap_or(Value::Null))
            .collect();
        for (exchange, body) in case.exchanges.iter().zip(&bodies) {
            if exchange.status == 200 && *body == Value::Null {
                found.push(Diagnostic::new(
                    &file,
                    exchange.at,
                    "case_invalid",
                    "The response of a good status is not JSON.",
                    "Copy the vendor's documented body, with {{ fake.KEY }} for each value.",
                ));
            }
        }

        let replay = Replay::new(answers);
        let at = case.address(self.spec.uses("org"));
        let result = self.read(&at, self.host(replay.clone()));
        let strict = matches!(case.expect, Expect::Values { .. });
        found.extend(self.requests(&file, case, &replay.sent.borrow(), strict));
        found.extend(self.unlisted(&file, case, &result));
        match (&case.expect, &result) {
            (Expect::Values { skipped, .. }, Ok(body)) => {
                found.extend(self.values(&file, case, &bodies, body));
                found.extend(self.skipped(&file, case, body, skipped));
                if name == "read" {
                    found.extend(self.steered(&at, &replay));
                }
                if name == PAGED.0 && !self.paged(&replay.sent.borrow()) {
                    found.push(Diagnostic::new(
                        &file,
                        case.expect_at,
                        "case_invalid",
                        "paged asks for no second page, so nothing proves next works.",
                        "Give the first response a token, and add the [[exchange]] that carries it.",
                    ));
                }
            }
            (Expect::Values { values, .. }, Err(fault)) => {
                let mut diagnostic = self.outcome(fault, EXPECT_READ);
                let place = values.iter().find_map(|key| self.find(&bodies, key, true));
                if let (Some((_, found)), Some(Value::Object(evidence))) =
                    (place, &mut diagnostic.evidence)
                {
                    evidence.insert("found".into(), found.into());
                }
                found.push(diagnostic);
            }
            (Expect::Outcome(kind), Err(fault)) if fault.kind == *kind => {}
            (Expect::Outcome(kind), Err(fault)) => found.push(self.outcome(fault, kind.word())),
            (Expect::Outcome(kind), Ok(_)) => found.push(
                Diagnostic::new(
                    &file,
                    case.expect_at,
                    "outcome_mismatch",
                    format!("The read worked, and the case expects {}.", kind.word()),
                    "Set partial when a good status carries failures. If the vendor's docs say this read works, the case is wrong: correct its status, response or outcome.",
                )
                .evidence(json!({"wanted": kind.word(), "got": EXPECT_READ})),
            ),
        }
        if let Err(fault) = &result
            && self.leaks(fault)
        {
            found.push(self.leak("read", "An error shows a value."));
        }
        found.into_iter().map(|d| d.case(name)).collect()
    }

    /// A fault where the case wanted something else, at the field that decided it.
    fn outcome(&self, fault: &Fault, wanted: &str) -> Diagnostic {
        let words = fault.words.as_ref();
        let field = fault.field.as_deref().unwrap_or_default();
        let fix = match fault.kind {
            Kind::InvalidResponse => {
                let fix = words.map(|w| w.fix.as_str()).unwrap_or_default();
                format!("{fix} If they agree, the case is wrong: correct its response or outcome.")
            }
            _ if fault.status.is_some() => {
                "Map the vendor's error code under [errors]. If the docs give this outcome, the case is wrong: correct its status or outcome.".into()
            }
            _ => format!("Correct {field}, or the case if the vendor's docs disagree with it."),
        };
        self.in_spec(
            field,
            "outcome_mismatch",
            format!(
                "Wanted {wanted}, got {}: {}",
                fault.kind.word(),
                words.map(|w| w.message.as_str()).unwrap_or_default()
            ),
            fix,
        )
        .evidence(json!({
            "wanted": wanted,
            "got": fault.kind.word(),
            "exit": fault.kind.exit(),
            "field": field,
        }))
    }

    fn requests(&self, file: &str, case: &Case, sent: &[Request], strict: bool) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        for (i, request) in sent.iter().enumerate() {
            match case.exchanges.get(i) {
                Some(exchange) => {
                    found.extend(self.request(file, exchange, request, strict));
                }
                None => found.push(
                    self.in_spec(
                        "read",
                        "request_mismatch",
                        format!("Request {} is one more than the case records.", i + 1),
                        "Record it as another [[exchange]], or stop asking for it.".into(),
                    )
                    .evidence(json!({"sent": self.shown(request)})),
                ),
            }
        }
        if let Some(exchange) = case.exchanges.get(sent.len()) {
            found.push(Diagnostic::new(
                file,
                exchange.at,
                "request_mismatch",
                format!("Request {} of the case was never sent.", sent.len() + 1),
                "Check request, capture and next in provider.toml, or remove the exchange.",
            ));
        }
        found
    }

    fn shown(&self, request: &Request) -> String {
        self.canaries.hide(&decode(&format!(
            "{} {}",
            request.method,
            path_of(&request.url)
        )))
    }

    /// Field by field: the request line, each header, the body.
    fn request(
        &self,
        file: &str,
        exchange: &Exchange,
        request: &Request,
        strict: bool,
    ) -> Vec<Diagnostic> {
        let step = request.step;
        let mut found = Vec::new();
        let wanted = exchange.request.render(encode_literal, |name| {
            let (planted, _) = Planted::parse(name).ok_or(())?;
            let value = planted
                .first()
                .map_or("", |planted| self.canaries.of(planted));
            Ok::<_, ()>(encode_segment(value))
        });
        let wanted = wanted.unwrap_or_default().replacen("%20", " ", 1);
        let sent = format!("{} {}", request.method, path_of(&request.url));
        if parts(&wanted) != parts(&sent) {
            found.push(
                self.in_spec(
                    &format!("read.{step}.request"),
                    "request_mismatch",
                    "The request is not the one the case records.".into(),
                    "Make request match the vendor's docs.".into(),
                )
                .evidence(json!({
                    "field": "request",
                    "wanted": self.canaries.hide(&decode(&wanted)),
                    "sent": self.canaries.hide(&decode(&sent)),
                })),
            );
        }

        let mut headers: BTreeMap<String, &str> = request
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str()))
            .collect();
        if self.spec.sign.is_some() {
            headers.retain(|name, _| !sigv4::OWNED.contains(&name.as_str()));
        }
        let recorded = exchange.headers.as_deref().unwrap_or_default();
        for (name, template, at) in recorded {
            let sent = headers.remove(name);
            if sent.is_some_and(|sent| self.canaries.leaked(sent))
                && template.names().next().is_none()
            {
                found.push(Diagnostic::new(
                    file,
                    *at,
                    "fixture_literal_value",
                    format!("{name} holds a literal where a credential belongs."),
                    "Write {{ fake.<credential name> }}. Revoke it if it was real.",
                ));
                continue;
            }
            let wanted = self.canaries.render(template, str::to_string);
            if sent != Some(wanted.as_str()) {
                found.push(
                    self.in_spec(
                        &format!("headers.{}", self.header_name(name)),
                        "request_mismatch",
                        format!("The {name} header is not the one the case records."),
                        "Make headers match the vendor's docs.".into(),
                    )
                    .evidence(json!({
                        "field": format!("headers.{name}"),
                        "wanted": self.header(&wanted),
                        "sent": sent.map(|sent| self.header(sent)),
                    })),
                );
            }
        }
        if strict {
            for name in headers.keys() {
                found.push(Diagnostic::new(
                    file,
                    exchange.at,
                    "request_mismatch",
                    format!("The {name} header is sent, and the case does not record it."),
                    format!("Add {name} to this exchange's headers."),
                ));
            }
        }

        let sent = request.body.as_deref();
        let sent = sent.and_then(|body| serde_json::from_str::<Value>(body).ok());
        match (&exchange.body, &sent) {
            (Some(template), _) => {
                let wanted = self.canaries.render(template, escaped);
                let wanted = serde_json::from_str::<Value>(&wanted).ok();
                if wanted != sent {
                    let shown = |body: &Option<Value>| {
                        body.as_ref()
                            .map(|body| self.canaries.hide(&body.to_string()))
                    };
                    found.push(
                        self.in_spec(
                            &format!("read.{step}.body"),
                            "request_mismatch",
                            "The body is not the one the case records.".into(),
                            "Make body, and next when it pages, match the vendor's docs.".into(),
                        )
                        .evidence(json!({
                            "field": "body",
                            "wanted": shown(&wanted),
                            "sent": shown(&sent),
                        })),
                    );
                }
            }
            (None, Some(_)) if strict => found.push(Diagnostic::new(
                file,
                exchange.at,
                "request_mismatch",
                "A body is sent, and the case does not record it.",
                "Add body to this exchange, as JSON text.",
            )),
            _ => {}
        }
        found
    }

    /// A header with nothing long and literal in it, in case someone pasted a token.
    fn header(&self, value: &str) -> String {
        let shown = self.canaries.hide(value);
        let word = |word: &str| {
            let dense = word.len() >= 20 && word.chars().any(|c| c.is_ascii_digit());
            if dense {
                "[hidden]".to_string()
            } else {
                word.to_string()
            }
        };
        shown.split(' ').map(word).collect::<Vec<_>>().join(" ")
    }

    fn header_name(&self, lower: &str) -> String {
        let mut headers = self.spec.headers.iter();
        headers
            .find(|(name, _)| name.eq_ignore_ascii_case(lower))
            .map_or(lower.to_string(), |(name, _)| name.clone())
    }

    /// The exchange and pointer where a key's fake was planted.
    fn find(&self, bodies: &[Value], key: &str, fake: bool) -> Option<(usize, String)> {
        let planted = if fake {
            Planted::Fake(key.into())
        } else {
            Planted::Decoy(key.into())
        };
        let value = self.canaries.values.get(&planted)?;
        let hit = |(i, body)| Some((i, locate(body, &|text| holds(text, Canaries::core(value)))?));
        bodies.iter().enumerate().find_map(hit)
    }

    fn values(&self, file: &str, case: &Case, bodies: &[Value], body: &EnvBody) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let Expect::Values { values, unset, .. } = &case.expect else {
            return found;
        };
        let step = self.spec.reads.len().saturating_sub(1);
        let read = &self.spec.reads[step];
        let field = |name: &str| format!("read.{step}.{name}");
        let name_field = match step.checked_sub(1) {
            Some(list) if read.keys.is_none() => format!("read.{list}.item"),
            _ if read.name.is_some() => field("name"),
            _ => field("keys"),
        };
        let value_field = if read.value.is_some() {
            field("value")
        } else {
            field("keys")
        };
        // The fix, when the fake sits inside something `keys` matches.
        let repair = |at: &(usize, String)| -> Option<String> {
            let rows = match &read.keys {
                Some(keys) => keys.find(&bodies[at.0])?,
                None => vec![(Path::default(), &bodies[at.0])],
            };
            rows.iter().find_map(|(row, _)| {
                let rest = at.1.strip_prefix(row.to_string().as_str())?;
                match rest {
                    "" => Some("Remove value.".to_string()),
                    rest => rest
                        .starts_with('/')
                        .then(|| format!("Set value = \"{rest}\".")),
                }
            })
        };
        let or_look = |at: Option<&(usize, String)>| {
            let fix = at.and_then(repair);
            fix.unwrap_or_else(|| "Point keys, name and value at the vendor's fields.".into())
        };

        for key in values {
            let wanted = self.canaries.values.get(&Planted::Fake(key.clone()));
            let got = body.keys.iter().find(|k| k.name == *key);
            let at = self.find(bodies, key, true);
            let pointer = at.as_ref().map(|(_, pointer)| pointer.clone());
            let got = got.map(|key| key.value.as_deref());
            match got {
                Some(Some(got)) if Some(got) == wanted.map(String::as_str) => {}
                Some(Some(got)) => match self.canaries.planted_in(got) {
                    Some(Planted::Decoy(_)) => {
                        let from = locate_exact(bodies, got);
                        found.push(
                            self.in_spec(
                                &value_field,
                                "value_is_decoy",
                                format!(
                                    "{key} was read from {}, which this case marks as a decoy.",
                                    from.as_deref().unwrap_or("a field")
                                ),
                                or_look(at.as_ref()),
                            )
                            .evidence(json!({"key": key, "read": from, "found": pointer})),
                        );
                    }
                    Some(planted) if !got.contains(Canaries::core(self.canaries.of(planted))) => {
                        found.push(
                            self.in_spec(
                                &value_field,
                                "value_altered",
                                format!("{key} came back still in base64."),
                                "Add decode = \"base64\" beside value.".into(),
                            )
                            .evidence(json!({"key": key, "found": pointer})),
                        );
                    }
                    Some(_) => found.push(
                        Diagnostic::new(
                            file,
                            self.key_line(case, key),
                            "value_altered",
                            format!("{key} did not come back as it was planted."),
                            "Use | json once for each JSON string the value sits inside, and plant each key's own fake.",
                        )
                        .evidence(json!({"key": key, "found": pointer})),
                    ),
                    None if at.is_some() => {
                        let from = locate_exact(bodies, got);
                        found.push(
                            self.in_spec(
                                &value_field,
                                "value_missing",
                                format!("{key} was read from a field that does not hold its value."),
                                or_look(at.as_ref()),
                            )
                            .evidence(json!({"key": key, "read": from, "found": pointer})),
                        );
                    }
                    None => found.push(self.literal(file, case, key)),
                },
                Some(None) if at.is_some() => found.push(
                    self.in_spec(
                        &value_field,
                        "value_missing",
                        format!("{key} was found and has no text where value points."),
                        or_look(at.as_ref()),
                    )
                    .evidence(json!({"key": key, "found": pointer})),
                ),
                None if at.is_some() => {
                    found.push(
                        self.in_spec(
                            &name_field,
                            "value_missing",
                            format!("{key} is in the response, and the read did not list it."),
                            "Point keys and name, or each and item, at the vendor's fields.".into(),
                        )
                        .evidence(json!({"key": key, "found": pointer})),
                    );
                }
                _ => found.push(Diagnostic::new(
                    file,
                    case.expect_at,
                    "case_invalid",
                    format!("{key} is expected, and no response plants it."),
                    format!("Write {{{{ fake.{key} }}}} where the vendor puts the value."),
                )),
            }
        }

        for key in unset {
            match body.keys.iter().find(|k| k.name == *key) {
                Some(got) if got.value.is_none() => {}
                Some(_) => found.push(
                    self.in_spec(
                        &value_field,
                        "value_unexpected",
                        format!("{key} has a value, and the case expects none."),
                        "Point value at the field the vendor leaves empty.".into(),
                    )
                    .evidence(json!({"key": key})),
                ),
                None => found.push(
                    self.in_spec(
                        &name_field,
                        "value_missing",
                        format!("{key} is expected with no value, and the read did not list it."),
                        "Point keys and name, or each and item, at the vendor's list.".into(),
                    )
                    .evidence(json!({"key": key})),
                ),
            }
        }

        let expected = |name: &String| values.contains(name) || unset.contains(name);
        for key in body.keys.iter().filter(|key| !expected(&key.name)) {
            let literal = key.value.as_deref();
            let literal = literal.is_some_and(|v| self.canaries.planted_in(v).is_none());
            if literal {
                found.push(self.literal(file, case, &key.name));
            }
            found.push(
                Diagnostic::new(
                    file,
                    case.expect_at,
                    "value_unexpected",
                    format!(
                        "{} was read, and the case does not expect it.",
                        self.canaries.hide(&key.name)
                    ),
                    "Add it to values or unset, or narrow keys if the vendor's row is not a key.",
                )
                .evidence(json!({"key": self.canaries.hide(&key.name)})),
            );
        }
        if body.skipped.iter().any(|name| self.canaries.leaked(name)) {
            found.push(self.leak(
                &name_field,
                "A value is read as a key's name, and names are shown.",
            ));
        }
        found
    }

    /// A fake is a value the read must return. One it may leave behind is a decoy.
    fn unlisted(
        &self,
        file: &str,
        case: &Case,
        result: &Result<EnvBody, Fault>,
    ) -> Vec<Diagnostic> {
        let values = match &case.expect {
            Expect::Values { values, .. } => values.as_slice(),
            Expect::Outcome(_) => &[],
        };
        let read = |key: &String| {
            let keys = result.iter().flat_map(|body| &body.keys);
            keys.into_iter().any(|k| k.name == *key)
        };
        let lost = case.answered().into_iter();
        // One that was read is reported as unexpected already.
        lost.filter(|key| !values.contains(key) && !read(key))
            .map(|key| {
                Diagnostic::new(
                    file,
                    self.key_line(case, &key),
                    "case_invalid",
                    format!("{key} is planted as a fake, and values does not list it."),
                    format!(
                        "Add {key} to values, or write {{{{ decoy.{key} }}}} if the read must not return it."
                    ),
                )
                .evidence(json!({"key": key}))
            })
            .collect()
    }

    /// A name penv leaves out is a key the person does not get, so a case says so.
    fn skipped(
        &self,
        file: &str,
        case: &Case,
        body: &EnvBody,
        wanted: &[String],
    ) -> Vec<Diagnostic> {
        let report = |name: &String, code, message: String, fix: &str| {
            let name = self.canaries.hide(name);
            Diagnostic::new(file, case.expect_at, code, format!("{name} {message}"), fix)
                .evidence(json!({"key": name}))
        };
        let extra = body.skipped.iter().filter(|name| !wanted.contains(name));
        let extra = extra.map(|name| {
            report(
                name,
                "value_unexpected",
                "is not a variable name, so penv skips it, and the case does not say so.".into(),
                "Add it to skipped, or narrow keys if the vendor's row is not a key.",
            )
        });
        let absent = wanted.iter().filter(|name| !body.skipped.contains(name));
        let absent = absent.map(|name| {
            report(
                name,
                "value_missing",
                "is expected in skipped, and the read did not skip it.".into(),
                "Correct skipped, or point keys and name at the vendor's list.",
            )
        });
        extra.chain(absent).collect()
    }

    /// The same answers at another address must not be the same read.
    fn steered(&self, at: &Address, first: &Replay) -> Vec<Diagnostic> {
        let line = |r: &Request| (r.url.clone(), r.headers.clone(), r.body.clone());
        let lines = |replay: &Replay| replay.sent.borrow().iter().map(line).collect::<Vec<_>>();
        let mut found = Vec::new();
        for part in ["project", "environment"] {
            let mut other = at.clone();
            match part {
                "project" => other.project.push_str("-2"),
                _ => other.environment.push_str("-2"),
            }
            let replay = Replay::new(first.answers.clone());
            let result = self.read(&other, self.host(replay.clone()));
            if result.is_ok() && lines(&replay) == lines(first) {
                found.push(self.in_spec(
                    "read",
                    "address_ignored",
                    format!("Another {part} sends the same requests and reads the same keys."),
                    format!("Put {{{{ {part} }}}} where the vendor chooses what to return."),
                ));
            }
        }
        found
    }

    /// Whether a `[[read]]` that pages was sent twice.
    fn paged(&self, sent: &[Request]) -> bool {
        let mut reads = self.spec.reads.iter().enumerate();
        reads
            .any(|(i, read)| read.next.is_some() && sent.iter().filter(|r| r.step == i).count() > 1)
    }

    fn literal(&self, file: &str, case: &Case, key: &str) -> Diagnostic {
        Diagnostic::new(
            file,
            self.key_line(case, key),
            "fixture_literal_value",
            format!("{key} holds a literal where a value belongs."),
            format!("Write {{{{ fake.{key} }}}}. Revoke it if it was real."),
        )
        .evidence(json!({"key": key}))
    }

    /// The line of a response that names `key`.
    fn key_line(&self, case: &Case, key: &str) -> Position {
        case.line_of(key).unwrap_or(case.expect_at)
    }

    fn leak(&self, field: &str, message: &str) -> Diagnostic {
        self.in_spec(
            field,
            "value_leaked",
            message.into(),
            "Point it at a field that never holds a value.".into(),
        )
    }

    fn leaks(&self, fault: &Fault) -> bool {
        self.canaries.leaked(&format!("{fault:?}"))
    }

    /// What no author writes: the rules every provider keeps.
    fn built_in(&self) -> Vec<Vec<Diagnostic>> {
        let org = if self.spec.uses("org") { "acme" } else { "" };
        let at = Address::new(org, "api", "production");
        let answer = |status, body: &str| {
            Replay::new(vec![Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            }])
        };
        let echo: Vec<_> = self.canaries.values.values().cloned().collect();
        let echo = json!({"message": echo, "errors": echo, "raw": echo.join(" ")}).to_string();
        let plain = "http://plain.example".to_string();

        let mut checks = Vec::new();
        let mut check = |name: &str, host: Host, sent: &Rc<Replay>, kind: Option<Kind>, max| {
            let result = self.read(&at, host);
            checks.push(self.verdict(name, result, sent.sent.borrow().len(), kind, max));
        };

        for (name, replay, kind) in [
            (
                "redirect_refused",
                answer(302, "{}"),
                Some(Kind::InvalidResponse),
            ),
            (
                "malformed_json",
                answer(200, "{\"cut\":"),
                Some(Kind::InvalidResponse),
            ),
            ("rate_limited", answer(429, ""), Some(Kind::RateLimited)),
            ("unavailable", answer(503, ""), Some(Kind::Unavailable)),
            ("offline", Replay::new(Vec::new()), Some(Kind::Offline)),
            ("leak_in_refusal", answer(400, &echo), None),
            ("leak_in_answer", answer(200, &echo), None),
        ] {
            check(name, self.host(replay.clone()), &replay, kind, 1);
        }

        let replay = answer(200, "{}");
        let host = self.host(replay.clone());
        let mut env = self.canaries.env(self.spec);
        for var in &self.spec.credentials {
            env.remove(&var.env);
        }
        let bare = Host {
            env: Rc::new(env),
            ..host.clone()
        };
        check("no_credential", bare, &replay, Some(Kind::NoCredential), 0);
        let withheld = Host {
            withheld: true,
            ..host.clone()
        };
        check("withheld", withheld, &replay, Some(Kind::NoCredential), 0);
        let http = Host {
            url: Some(plain),
            ..host
        };
        check("plain_http_refused", http, &replay, Some(Kind::Invalid), 0);
        checks
    }

    fn verdict(
        &self,
        name: &str,
        result: Result<EnvBody, Fault>,
        sent: usize,
        kind: Option<Kind>,
        max: usize,
    ) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let got = match &result {
            Ok(_) => EXPECT_READ,
            Err(fault) => fault.kind.word(),
        };
        if kind.is_some_and(|kind| kind.word() != got) || sent > max {
            let wanted = kind.map_or("any", Kind::word);
            found.push(
                self.in_spec(
                    "",
                    "rule_broken",
                    format!("The rule {name} does not hold for this provider."),
                    "This is a fault in penv, not in the folder: report it.".into(),
                )
                .evidence(json!({"wanted": wanted, "got": got, "requests": sent})),
            );
        }
        if let Err(fault) = &result
            && self.leaks(fault)
        {
            found.push(self.leak("", "An error shows a value."));
        }
        let name = format!("built-in {name}");
        found.into_iter().map(|d| d.case(&name)).collect()
    }
}

fn locate_exact(bodies: &[Value], value: &str) -> Option<String> {
    bodies
        .iter()
        .find_map(|body| locate(body, &|text| holds(text, value)))
}

/// The path and query of a URL.
fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.find('/').map_or("/", |at| &rest[at..])
}

/// A request line decoded piece by piece, so `%20` and a space are the same and
/// `/` and `%2F` are not.
fn parts(line: &str) -> (String, Vec<String>, Vec<(String, String)>) {
    let (method, target) = line.split_once(' ').unwrap_or((line, ""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = query.split('&').filter(|pair| !pair.is_empty());
    let mut query: Vec<_> = query
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect();
    query.sort();
    (
        method.to_string(),
        path.split('/').map(decode).collect(),
        query,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_built_in_rule_that_does_not_hold_is_reported() {
        let folder = Folder::built_in("doppler").unwrap();
        let spec = Spec::parse("doppler", folder.file(spec::FILE).unwrap()).unwrap();
        let runner = Runner::new(&spec, &BTreeMap::new(), 7);
        let read = Ok(EnvBody::default());
        let found = runner.verdict("withheld", read, 1, Some(Kind::NoCredential), 0);
        assert_eq!(found[0].code, "rule_broken");
        assert_eq!(found[0].case.as_deref(), Some("built-in withheld"));
        let token = runner.canaries.of(&Planted::Fake("token".into()));
        let fault = Fault {
            kind: Kind::Auth,
            status: None,
            field: Some(token.to_string()),
            words: None,
        };
        let found = runner.verdict("leak", Err(fault), 1, None, 1);
        assert_eq!(found[0].code, "value_leaked");
        assert!(!format!("{found:?}").contains(Canaries::core(token)));
    }
}
