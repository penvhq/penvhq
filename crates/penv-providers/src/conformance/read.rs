//! Replays one case against the engine and says, field by field, what differs.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use penv_cloud::api::encode_segment;
use penv_cloud::{Address, EnvBody, Fetched};
use serde_json::{Value, json};

use super::canaries::{Canaries, escaped, holds};
use super::{EXPECT_READ, NOW, PAGED, PARTIAL, REQUIRED, paged};
use crate::address::Parts;
use crate::case::{Case, Exchange, Expect, Planted, Values};
use crate::diagnostic::{Diagnostic, Position};
use crate::engine::{CONTENT_TYPE, Interpreter};
use crate::pointer::{Path, Pointer, locate};
use crate::program::NoPrograms;
use crate::provider::{Ask, Fault, Host, Kind, Request, Response, Transport, Unreachable};
use crate::sigv4;
use crate::spec::{self, Read, Runs, Spec, Store};
use crate::template::{decode, encode_literal};

mod program;

/// Answers each request with the next recorded exchange, and remembers both.
pub(super) struct Replay {
    answers: Vec<Response>,
    pub sent: RefCell<Vec<Request>>,
}

impl Replay {
    pub fn new(answers: Vec<Response>) -> Rc<Replay> {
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
            step: request.step.clone(),
            method: request.method,
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        });
        self.answers.get(sent.len() - 1).cloned().ok_or(Unreachable)
    }
}

pub struct Runner<'a> {
    pub(super) spec: &'a Spec,
    pub canaries: Canaries,
    pub(super) cases: &'a BTreeMap<String, Case>,
    /// The steps that write and were asked for by a case.
    pub(super) used: RefCell<BTreeSet<String>>,
}

impl<'a> Runner<'a> {
    pub fn new(spec: &'a Spec, cases: &'a BTreeMap<String, Case>, seed: u64) -> Runner<'a> {
        Runner {
            spec,
            canaries: Canaries::new(spec, cases, seed),
            cases,
            used: RefCell::default(),
        }
    }

    fn read(&self, name: Option<&str>, at: &Address, host: Host) -> Result<EnvBody, Fault> {
        let provider = Interpreter::new(self.spec.clone(), name, host);
        let ask = Ask {
            at,
            environment: &at.environment,
            now: NOW,
        };
        match provider.read(&ask)? {
            Fetched::Body { body, .. } => Ok(body),
            Fetched::NotModified => Ok(EnvBody::default()),
        }
    }

    pub(super) fn host(&self, transport: Rc<Replay>) -> Host {
        Host {
            url: None,
            env: Rc::new(self.canaries.env(self.spec)),
            withheld: false,
            transport,
            programs: Rc::new(NoPrograms),
        }
    }

    pub(super) fn in_spec(
        &self,
        field: &str,
        code: &'static str,
        message: String,
        fix: String,
    ) -> Diagnostic {
        Diagnostic::new(
            spec::FILE,
            self.spec.position(field),
            code,
            self.canaries.hide(&message),
            fix,
        )
    }

    /// `role` is the case's name without its product.
    pub fn case(&self, name: &str, role: &str, case: &Case) -> Vec<Diagnostic> {
        if self.spec.starts().is_some() {
            return self.started(name, role, case);
        }
        let file = format!("cases/{name}.toml");
        let mut found = Vec::new();
        let expected = match &case.expect {
            Expect::Values(_) => EXPECT_READ,
            Expect::Outcome(kind) => kind.word(),
            Expect::Written(wanted) => return self.written(name, role, case, wanted),
        };
        let product = case.name.as_deref();
        let known = [PAGED, PARTIAL];
        let mut known = REQUIRED.iter().chain(&known);
        let allowed = known.find(|(required, _)| *required == role);
        if let Some((_, allowed)) = allowed.filter(|(_, allowed)| !allowed.contains(&expected)) {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                format!("{name} expects {expected}."),
                format!("{name} expects one of: {}.", allowed.join(", ")),
            ));
        }
        let empty = matches!(&case.expect, Expect::Values(v) if v.values.is_empty() && v.withheld.is_empty());
        if role == "read" && empty {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                "read expects no key, so nothing proves one is found.",
                "Write Values = [\"KEY\"], with {{ fake.KEY }} in a response, or Withheld = [\"KEY\"].",
            ));
        }
        if role == PARTIAL.0 && case.exchanges.last().is_none_or(|e| e.status != 200) {
            found.push(Diagnostic::new(
                &file,
                case.expect_at,
                "case_invalid",
                "partial does not end in a 200, so nothing proves a good status can fail.",
                "Record the 200 that carries the vendor's per-key errors.",
            ));
        }

        let answers = self.answers(case);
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
        let at = case.address(self.spec.uses(product, "org"));
        let result = self.read(product, &at, self.host(replay.clone()));
        let strict = matches!(case.expect, Expect::Values(_));
        found.extend(self.requests(&file, case, &replay.sent.borrow(), strict));
        found.extend(self.unlisted(&file, case, &result));
        match (&case.expect, &result) {
            (Expect::Values(wanted), Ok(body)) => {
                found.extend(self.values(&file, case, &at, wanted, &bodies, body));
                found.extend(self.skipped(&file, case, body, &wanted.skipped));
                if role == "read" {
                    found.extend(self.steered(product, &at, &replay, body));
                }
                if role == PAGED.0 && !self.paged(&replay.sent.borrow()) {
                    found.push(Diagnostic::new(
                        &file,
                        case.expect_at,
                        "case_invalid",
                        "paged reads no second page, so nothing proves NextPage works.",
                        "Give the first response a next page, and add the [[Exchange]] that asks for it.",
                    ));
                }
            }
            (Expect::Values(wanted), Err(fault)) => {
                let mut diagnostic = self.outcome(fault, EXPECT_READ);
                let place = wanted.values.iter().find_map(|key| self.find(&bodies, key, true));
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
                    "Set FailIfFound when a good status carries failures. If the vendor's docs say this read works, the case is wrong: correct its Status, Response or Outcome.",
                )
                .evidence(json!({"wanted": kind.word(), "got": EXPECT_READ})),
            ),
            (Expect::Written(_), _) => {}
        }
        if let Err(fault) = &result
            && self.leaks(fault)
        {
            found.push(self.leak("", "An error shows a value."));
        }
        found.extend(self.in_urls(&replay.sent.borrow()));
        found.into_iter().map(|d| d.case(name)).collect()
    }

    /// What the vendor answers in a case, in its order.
    pub(super) fn answers(&self, case: &Case) -> Vec<Response> {
        let answer = |exchange: &Exchange| Response {
            status: exchange.status,
            headers: Vec::new(),
            body: self
                .canaries
                .render(&exchange.response, escaped)
                .into_bytes(),
        };
        case.exchanges.iter().map(answer).collect()
    }

    pub(super) fn in_urls(&self, sent: &[Request]) -> Vec<Diagnostic> {
        let leaky = |request: &&Request| self.canaries.leaked(&decode(&request.url));
        let leaks = sent.iter().filter(leaky).map(|request| {
            self.leak(
                &format!("{}.Request", request.step),
                "A value is sent in a URL, and URLs are kept in logs.",
            )
        });
        leaks.collect()
    }

    /// A fault where the case wanted something else, at the field that decided it.
    fn outcome(&self, fault: &Fault, wanted: &str) -> Diagnostic {
        let words = fault.words.as_ref();
        let field = fault.field.as_deref().unwrap_or_default();
        let fix = match fault.kind {
            Kind::InvalidResponse => {
                let fix = words.map(|w| w.fix.as_str()).unwrap_or_default();
                format!("{fix} If they agree, the case is wrong: correct its Response or Outcome.")
            }
            _ if fault.status.is_some() => {
                "Map the vendor's error code under [Errors]. If the docs give this outcome, the case is wrong: correct its Status or Outcome.".into()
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

    /// `strict`: the case says all of each request, not only what matters to it.
    /// A write says each body and each header of a step in any case.
    pub(super) fn requests(
        &self,
        file: &str,
        case: &Case,
        sent: &[Request],
        strict: bool,
    ) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        for (i, request) in sent.iter().enumerate() {
            match case.exchanges.get(i) {
                Some(exchange) => {
                    found.extend(self.request(file, case, exchange, request, strict));
                }
                None => found.push(
                    self.in_spec(
                        &request.step,
                        "request_mismatch",
                        format!("Request {} is one more than the case records.", i + 1),
                        "Record it as another [[Exchange]], or stop asking for it.".into(),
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
                "Check Request, Capture and NextPage in provider.toml, or remove the exchange.",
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
        case: &Case,
        exchange: &Exchange,
        request: &Request,
        strict: bool,
    ) -> Vec<Diagnostic> {
        let step = &request.step;
        let writes = matches!(case.expect, Expect::Written(_));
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
                    &format!("{step}.Request"),
                    "request_mismatch",
                    "The request is not the one the case records.".into(),
                    "Make Request match the vendor's docs.".into(),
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
                        &self.header_field(step, name),
                        "request_mismatch",
                        format!("The {name} header is not the one the case records."),
                        "Make Headers match the vendor's docs.".into(),
                    )
                    .evidence(json!({
                        "field": format!("headers.{name}"),
                        "wanted": self.header(&wanted),
                        "sent": sent.map(|sent| self.header(sent)),
                    })),
                );
            }
        }
        // penv's own, which no file writes.
        if !self.writes_header(step, CONTENT_TYPE) {
            headers.remove(&CONTENT_TYPE.to_ascii_lowercase());
        }
        let own = |name: &str| self.header_field(step, name).starts_with(step.as_str());
        for name in headers.keys() {
            if strict || writes && own(name) {
                found.push(Diagnostic::new(
                    file,
                    exchange.at,
                    "request_mismatch",
                    format!("The {name} header is sent, and the case does not record it."),
                    format!("Add {name} to this exchange's Headers."),
                ));
            }
        }

        let sent = request.body.as_deref();
        let sent = sent.and_then(|body| serde_json::from_str::<Value>(body).ok());
        let plain = |body: Value| {
            if writes {
                self.canaries.plain(body)
            } else {
                body
            }
        };
        let sent = sent.map(plain);
        match (&exchange.body, &sent) {
            (Some(template), _) => {
                let wanted = self.canaries.render(template, escaped);
                let wanted = serde_json::from_str::<Value>(&wanted).ok().map(plain);
                if wanted != sent {
                    let shown = |body: &Option<Value>| {
                        body.as_ref()
                            .map(|body| self.canaries.hide(&body.to_string()))
                    };
                    found.push(
                        self.in_spec(
                            &format!("{step}.Body"),
                            "request_mismatch",
                            "The body is not the one the case records.".into(),
                            "Make Body, and NextPage when it pages, match the vendor's docs."
                                .into(),
                        )
                        .evidence(json!({
                            "field": "body",
                            "wanted": shown(&wanted),
                            "sent": shown(&sent),
                        })),
                    );
                }
            }
            (None, Some(_)) if strict || writes => found.push(Diagnostic::new(
                file,
                exchange.at,
                "request_mismatch",
                "A body is sent, and the case does not record it.",
                "Add Body to this exchange, as JSON text.",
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

    /// Whether the file has the header, at the step or at the top.
    fn writes_header(&self, step: &str, name: &str) -> bool {
        let steps = self.spec.stores.iter().flat_map(Store::steps);
        let own = steps.filter(|other| other.field == step);
        let mut all = own.flat_map(|step| &step.headers).chain(&self.spec.headers);
        all.any(|(other, _)| other.eq_ignore_ascii_case(name))
    }

    /// Where a sent header is written: at the step, or at the top of the file.
    fn header_field(&self, step: &str, lower: &str) -> String {
        let is = |name: &str| name.eq_ignore_ascii_case(lower);
        let mut steps = self.spec.stores.iter().flat_map(Store::steps);
        let own = steps.find(|other| other.field == *step);
        let own = own.is_some_and(|step| step.headers.iter().any(|(name, _)| is(name)));
        let place = if own {
            format!("{step}.Headers")
        } else {
            "Headers".to_string()
        };
        let headers = self.spec.headers.iter().map(|(name, _)| name);
        let mut headers = headers.filter(|name| is(name));
        match headers.next() {
            Some(name) if !own => format!("{place}.{name}"),
            _ => place,
        }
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

    /// Every key the case wants, and every key it does not.
    fn values(
        &self,
        file: &str,
        case: &Case,
        at: &Address,
        wanted: &Values,
        bodies: &[Value],
        body: &EnvBody,
    ) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let Values {
            values,
            unset,
            withheld,
            ..
        } = wanted;
        let stores = self.spec.stores_of(case.name.as_deref());
        let lists: Vec<_> = stores
            .filter_map(|(_, store)| Points::of(store, at))
            .collect();
        let Some(first) = lists.first() else {
            return found;
        };
        // The store whose list the fake stands in, else the first.
        let list = |at: Option<&(usize, String)>| {
            let holds = |points: &&Points| at.is_some_and(|at| points.repair(bodies, at).is_some());
            lists.iter().find(holds).unwrap_or(first)
        };
        let or_look = |at: Option<&(usize, String)>| {
            let fix = at.and_then(|at| list(Some(at)).repair(bodies, at));
            fix.unwrap_or_else(|| {
                "Point VariablesAt, NameAt and ValueAt at the vendor's fields.".into()
            })
        };

        for key in values {
            let wanted = self.canaries.values.get(&Planted::Fake(key.clone()));
            let got = body.keys.iter().find(|k| k.name == *key);
            let at = self.find(bodies, key, true);
            let value_field = &list(at.as_ref()).value_field;
            let name_field = &list(at.as_ref()).name_field;
            let pointer = at.as_ref().map(|(_, pointer)| pointer.clone());
            let got = got.map(|key| key.value.as_deref());
            match got {
                Some(Some(got)) if Some(got) == wanted.map(String::as_str) => {}
                Some(Some(got)) => match self.canaries.planted_in(got) {
                    Some(Planted::Decoy(_)) => {
                        let from = locate_exact(bodies, got);
                        found.push(
                            self.in_spec(
                                value_field,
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
                                value_field,
                                "value_altered",
                                format!("{key} came back still in base64."),
                                "Add DecodeValue = \"base64\" beside ValueAt.".into(),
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
                                value_field,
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
                        value_field,
                        "value_missing",
                        format!("{key} was found and has no text where ValueAt points."),
                        or_look(at.as_ref()),
                    )
                    .evidence(json!({"key": key, "found": pointer})),
                ),
                None if at.is_some() => {
                    found.push(
                        self.in_spec(
                            name_field,
                            "value_missing",
                            format!("{key} is in the response, and the read did not list it."),
                            "Point VariablesAt and NameAt at the vendor's fields.".into(),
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

        let value_field = &first.value_field;
        let name_field = &first.name_field;
        let empty = unset.iter().map(|key| (key, false));
        for (key, is_withheld) in empty.chain(withheld.iter().map(|key| (key, true))) {
            let (what, fix) = if is_withheld {
                (
                    "withheld",
                    "Set ValueAt = \"withheld\", or ValueWithheldIf where the vendor says so.",
                )
            } else {
                (
                    "with no value",
                    "Point ValueAt at the field the vendor leaves empty.",
                )
            };
            match body.keys.iter().find(|k| k.name == *key) {
                Some(got) if got.value.is_none() && got.redacted == is_withheld => {}
                Some(got) => found.push(
                    self.in_spec(
                        value_field,
                        "value_unexpected",
                        match (&got.value, got.redacted) {
                            (Some(_), _) => {
                                format!("{key} has a value, and the case expects it {what}.")
                            }
                            (None, true) => {
                                format!("{key} is withheld, and the case expects it {what}.")
                            }
                            (None, false) => {
                                format!("{key} has no value, and the case expects it {what}.")
                            }
                        },
                        fix.into(),
                    )
                    .evidence(json!({"key": key})),
                ),
                None => found.push(
                    self.in_spec(
                        name_field,
                        "value_missing",
                        format!("{key} is expected {what}, and the read did not list it."),
                        "Point VariablesAt and NameAt at the vendor's list.".into(),
                    )
                    .evidence(json!({"key": key})),
                ),
            }
        }

        for key in body.keys.iter().filter(|key| !wanted.names(&key.name)) {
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
                    "Add it to Values, Unset or Withheld, or narrow VariablesAt if the vendor's row is not a key.",
                )
                .evidence(json!({"key": self.canaries.hide(&key.name)})),
            );
        }
        if body.skipped.iter().any(|name| self.canaries.leaked(name)) {
            found.push(self.leak(
                name_field,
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
            Expect::Values(wanted) => wanted.values.as_slice(),
            Expect::Outcome(_) => &[],
            Expect::Written(_) => &[],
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
                    format!("{key} is planted as a fake, and Values does not list it."),
                    format!(
                        "Add {key} to Values, or write {{{{ decoy.{key} }}}} if the read must not return it."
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
                "Add it to Skipped, or narrow VariablesAt if the vendor's row is not a key.",
            )
        });
        let absent = wanted.iter().filter(|name| !body.skipped.contains(name));
        let absent = absent.map(|name| {
            report(
                name,
                "value_missing",
                "is expected in Skipped, and the read did not skip it.".into(),
                "Correct Skipped, or point VariablesAt and NameAt at the vendor's list.",
            )
        });
        extra.chain(absent).collect()
    }

    /// The same answers at another address must not be the same read.
    fn steered(
        &self,
        name: Option<&str>,
        at: &Address,
        first: &Replay,
        read: &EnvBody,
    ) -> Vec<Diagnostic> {
        let line = |r: &Request| (r.url.clone(), r.headers.clone(), r.body.clone());
        let lines = |replay: &Replay| replay.sent.borrow().iter().map(line).collect::<Vec<_>>();
        let mut found = Vec::new();
        for part in ["project", "environment"] {
            let mut other = at.clone();
            match part {
                "project" => other.project.push('2'),
                _ => other.environment.push('2'),
            }
            let replay = Replay::new(first.answers.clone());
            let result = self.read(name, &other, self.host(replay.clone()));
            let keys = |body: &EnvBody| -> Vec<_> {
                let keys = body.keys.iter();
                keys.map(|key| (key.name.clone(), key.value.clone()))
                    .collect()
            };
            let same = result.is_ok_and(|body| keys(&body) == keys(read));
            if same && lines(&replay) == lines(first) {
                let mut stores = self.spec.stores_of(name);
                let field =
                    stores.find_map(|(_, store)| Some(store.reads.first()?.step.field.clone()));
                found.push(self.in_spec(
                    &field.unwrap_or_default(),
                    "address_ignored",
                    format!("Another {part} sends the same requests and reads the same keys."),
                    format!("Put {{{{ {part} }}}} where the vendor chooses what to return."),
                ));
            }
        }
        found
    }

    /// Whether some list was read past its first page.
    fn paged(&self, sent: &[Request]) -> bool {
        let reads = self.spec.stores.iter().flat_map(|store| &store.reads);
        reads.filter(|read| paged(&read.step.next)).any(|read| {
            let asked = sent.iter().filter(|r| r.step == read.step.field);
            let asked: BTreeSet<_> = asked.map(|r| (&r.url, &r.body)).collect();
            // A numbered list always asks for page 2, to see that it is empty.
            let numbered = read.step.next == Some(spec::NextPage::Numbered);
            asked.len() > 1 + usize::from(numbered)
        })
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

    pub(super) fn leak(&self, field: &str, message: &str) -> Diagnostic {
        self.in_spec(
            field,
            "value_leaked",
            message.into(),
            "Point it at a field that never holds a value.".into(),
        )
    }

    pub(super) fn leaks(&self, fault: &Fault) -> bool {
        self.canaries.leaked(&format!("{fault:?}"))
    }

    /// What no author writes: the rules every provider keeps.
    pub fn built_in(&self) -> Vec<Vec<Diagnostic>> {
        let names = self.spec.names().into_iter();
        let names: Vec<_> = names.collect();
        if self.spec.starts().is_some() {
            let rules = names.iter().flat_map(|name| self.program_rules(*name));
            return rules.collect();
        }
        let reads = names.iter().flat_map(|name| self.rules(*name));
        reads.chain(self.write_rules()).collect()
    }

    fn rules(&self, name: Option<&str>) -> Vec<Vec<Diagnostic>> {
        // An answer that says nothing wrong lets a Read that only checks pass.
        let steps = self
            .spec
            .stores_of(name)
            .map(|(_, store)| store.reads.len());
        let steps = steps.sum::<usize>();
        let org = if self.spec.uses(name, "org") {
            "acme"
        } else {
            ""
        };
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
        let mut check = |rule: &str, host: Host, sent: &Rc<Replay>, kind: Option<Kind>, max| {
            let result = self.read(name, &at, host);
            checks.push(self.verdict(rule, result, sent.sent.borrow().len(), kind, max));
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
            let max = if name == "leak_in_answer" { steps } else { 1 };
            check(name, self.host(replay.clone()), &replay, kind, max);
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
        // With no credential it must have, a provider sends the request, as it should.
        if self.spec.credentials.iter().any(|var| !var.optional) {
            check("no_credential", bare, &replay, Some(Kind::NoCredential), 0);
        }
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

    pub fn verdict(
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

/// Where a store's file looks for its keys, for a diagnostic to point at.
struct Points<'a> {
    list: &'a Read,
    /// The Read whose answer holds the value.
    value: &'a Read,
    rows: Pointer,
    name_field: String,
    value_field: String,
}

impl<'a> Points<'a> {
    fn of(store: &'a Store, at: &Address) -> Option<Points<'a>> {
        let list = store.list()?;
        let mut reads = store.reads.iter();
        let one = reads.find(|r| r.step.runs == Runs::PerVariable && r.value_at.is_some());
        let value = one.unwrap_or(list);
        let names = Parts {
            org: &at.org,
            project: &at.project,
            environment: &at.environment,
        }
        .names();
        let part = |name: &str| {
            let part = names.get(name.trim()).and_then(Value::as_str);
            part.map(str::to_string).ok_or(())
        };
        let field = |read: &Read, word: &str| format!("{}.{word}", read.step.field);
        let name = if list.name_at.is_some() {
            "NameAt"
        } else {
            "VariablesAt"
        };
        let from = if value.value_at.is_some() {
            "ValueAt"
        } else {
            "VariablesAt"
        };
        Some(Points {
            rows: list.variables_at.as_ref()?.render(part).ok()?,
            name_field: field(list, name),
            value_field: field(value, from),
            list,
            value,
        })
    }

    /// The fix, when the fake sits inside something VariablesAt matches.
    fn repair(&self, bodies: &[Value], at: &(usize, String)) -> Option<String> {
        let rows = if std::ptr::eq(self.list, self.value) {
            self.rows.find(&bodies[at.0])?
        } else {
            vec![(Path::default(), &bodies[at.0])]
        };
        rows.iter().find_map(|(row, _)| {
            let rest = at.1.strip_prefix(row.to_string().as_str())?;
            match rest {
                "" => Some("Remove ValueAt.".to_string()),
                rest => rest
                    .starts_with('/')
                    .then(|| format!("Set ValueAt = \"{rest}\".")),
            }
        })
    }
}
