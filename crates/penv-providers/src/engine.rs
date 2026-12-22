use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::api::encode_segment;
use penv_cloud::b64;
use penv_cloud::error::printable;
use penv_cloud::{Address, CloudKey, EnvBody, Fetched};
use serde_json::{Value, json};

use crate::pointer::{Path, Pointer};
use crate::provider::{Ask, Fault, Host, Kind, MAX_BODY, Provider, Request, Response, Words};
use crate::sigv4;
use crate::spec::{Carry, ITEM, Read, Spec, Var, is_label, plain_url};
use crate::template::{Part, Template, encode_literal};

/// A vendor that keeps answering with a next page never ends otherwise.
const MAX_PAGES: usize = 1000;
/// Each is one request, so a list read one by one stops here.
const MAX_ITEMS: usize = 1000;

/// Runs one `provider.toml`.
pub struct Interpreter {
    spec: Spec,
    host: Host,
}

/// A failure before it has words.
struct Stop {
    kind: Kind,
    status: Option<u16>,
    field: String,
    /// Our own sentence, for the kinds whose cause is not the kind itself.
    detail: Option<(String, String)>,
}

type Step<T> = Result<T, Stop>;

/// Names a request is built from. Credentials are never among them.
type Names = BTreeMap<String, String>;

/// What every request of one read shares.
struct Run<'a> {
    base: String,
    given: &'a Names,
    headers: Vec<(String, String)>,
    now: u64,
}

impl Stop {
    fn new(kind: Kind, field: impl Into<String>) -> Stop {
        Stop {
            kind,
            status: None,
            field: field.into(),
            detail: None,
        }
    }

    fn because(mut self, message: impl Into<String>, fix: impl Into<String>) -> Stop {
        self.detail = Some((message.into(), fix.into()));
        self
    }

    fn status(mut self, status: u16) -> Stop {
        self.status = Some(status);
        self
    }

    /// The vendor's answer does not have the shape the definition gives it.
    fn shape(field: impl Into<String>, message: impl Into<String>) -> Stop {
        Stop::new(Kind::InvalidResponse, field).because(
            message,
            "Compare provider.toml with the vendor's documented response.",
        )
    }
}

impl Interpreter {
    pub fn new(spec: Spec, host: Host) -> Interpreter {
        Interpreter { spec, host }
    }

    fn env<'a>(&'a self, var: &'a Var) -> Option<&'a str> {
        let set = self.host.env.get(&var.env).filter(|v| !v.is_empty());
        set.or(var.default.as_ref()).map(String::as_str)
    }

    /// Every value the environment gives, by placeholder name.
    fn given(&self) -> Step<Names> {
        let missing = |vars: &[Var]| -> Vec<String> {
            vars.iter()
                .filter(|var| !var.optional && self.env(var).is_none())
                .map(|var| var.env.clone())
                .collect()
        };
        let name = &self.spec.name;
        if self.host.withheld {
            return Err(Stop::new(Kind::NoCredential, "credential").because(
                format!("Only a file in the repository names this address for {name}, so penv sends it no credential."),
                "Ask the user to set the address in their own environment if they trust it.",
            ));
        }
        let lost = missing(&self.spec.credentials);
        if !lost.is_empty() {
            let lost = lost.join(" and ");
            return Err(Stop::new(Kind::NoCredential, "credential").because(
                format!("{name} needs {lost}, and it is not set."),
                format!("Ask the user to set {lost} in the shell that starts you."),
            ));
        }
        let mut lost = missing(&self.spec.settings);
        if self.host.url.is_some() {
            let url: Vec<_> = self.spec.url.names().collect();
            let vars = &self.spec.settings;
            lost.retain(|env| {
                !vars.iter().any(|v| {
                    let signed = self.spec.sign.is_some() && v.name == "region";
                    v.env == *env && url.contains(&v.name.as_str()) && !signed
                })
            });
        }
        if !lost.is_empty() {
            let lost = lost.join(" and ");
            return Err(Stop::new(Kind::Invalid, "setting").because(
                format!("{name} needs {lost}, and it is not set."),
                format!("Set {lost}."),
            ));
        }
        let mut given = Names::new();
        for var in self.spec.vars() {
            let Some(value) = self.env(var) else { continue };
            if value.chars().any(char::is_control) {
                return Err(Stop::new(Kind::Invalid, "setting").because(
                    format!("{} has a line break or control character in it.", var.env),
                    format!("Set {} again without the trailing newline.", var.env),
                ));
            }
            given.insert(var.name.clone(), value.to_string());
        }
        // The signature names the region, whatever host the request goes to.
        if self.spec.sign.is_some() && !given.get("region").is_some_and(|r| is_label(r)) {
            return Err(Stop::new(Kind::Invalid, "setting").because(
                "The region setting is not the name of a region.",
                "Set it to a name such as us-east-1.",
            ));
        }
        Ok(given)
    }

    fn base(&self, given: &Names) -> Step<String> {
        let bad = |message: String| {
            Stop::new(Kind::Invalid, "url").because(
                message,
                "Use an https address with a host and nothing after its path.",
            )
        };
        let whole = self.spec.url_setting().is_some();
        let url = match &self.host.url {
            Some(url) => url.clone(),
            None => self.spec.url.render(str::to_string, |name| {
                let value = given.get(name).cloned().unwrap_or_default();
                if whole || is_label(&value) {
                    Ok(value)
                } else {
                    Err(bad(format!(
                        "The {name} setting is not one part of a host name."
                    )))
                }
            })?,
        };
        plain_url(&url).ok_or_else(|| {
            bad(format!(
                "The address of {} is not a plain https URL, and a credential only travels over https.",
                self.spec.name
            ))
        })
    }

    fn headers(&self, given: &Names) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, template) in &self.spec.headers {
            // An optional value that is not set leaves its whole header out.
            let value = template.render(str::to_string, |n| given.get(n).cloned().ok_or(()));
            let Ok(value) = value else { continue };
            out.push((name.clone(), value));
        }
        out
    }

    fn fetch(&self, ask: &Ask) -> Step<EnvBody> {
        let mut names = address(ask)?;
        if ask.at.org.is_empty() && self.spec.uses("org") {
            return Err(Stop::new(Kind::Invalid, "read").because(
                format!("{} needs two parts in its address.", self.spec.name),
                format!("Write # @penv={}:<org>/<project>.", self.spec.slug),
            ));
        }
        if !ask.at.org.is_empty() && !self.spec.uses("org") {
            return Err(Stop::new(Kind::Invalid, "read").because(
                format!(
                    "{} has one part in its address, and this one has two.",
                    self.spec.name
                ),
                format!("Write # @penv={}:<project>.", self.spec.slug),
            ));
        }
        let given = self.given()?;
        let run = Run {
            base: self.base(&given)?,
            headers: self.headers(&given),
            given: &given,
            now: ask.now,
        };
        for setting in &self.spec.settings {
            if let Some(value) = given.get(&setting.name) {
                names.insert(setting.name.clone(), value.clone());
            }
        }

        let mut keys = Keys::default();
        let mut items = Vec::new();
        for (i, read) in self.spec.reads.iter().enumerate() {
            let field = format!("read.{i}");
            if let Some(each) = &read.each {
                let last = &self.spec.reads[i + 1];
                let only = Only::new(last, &names, &format!("read.{}", i + 1))?;
                self.pages(&run, i, &names, &mut |answer| {
                    for (_, row) in rows(each, answer, &format!("{field}.each"))? {
                        let item = item(read, row, &format!("{field}.item"))?;
                        match only.fit(&item) {
                            Fit::Dropped => continue,
                            Fit::Key(name) if !is_identifier(name) => keys.skip(name),
                            _ => items.push(item),
                        }
                        keys.matched = true;
                    }
                    if items.len() > MAX_ITEMS {
                        return Err(Stop::shape(
                            format!("{field}.each"),
                            format!("The list has more than {MAX_ITEMS} keys, and each is read with a request of its own."),
                        ));
                    }
                    Ok(())
                })?;
            } else if read.keys.is_some() {
                let only = Only::new(read, &names, &field)?;
                self.pages(&run, i, &names, &mut |answer| {
                    collect(read, answer, &only, &field, &mut keys)
                })?;
            } else if read.capture.is_empty() {
                let only = Only::new(read, &names, &field)?;
                for item in items.drain(..) {
                    names.insert(ITEM.to_string(), item.clone());
                    let answer = self.answer(&run, i, &names, None)?;
                    keys.take(read, &item, &answer, &only, &field)?;
                }
            } else {
                let answer = self.answer(&run, i, &names, None)?;
                for (name, from) in &read.capture {
                    let at = format!("{field}.capture");
                    names.insert(name.clone(), captured(from, &answer, name, &at)?);
                }
            }
            // A namespace made of name prefixes exists only through its secrets.
            if (read.prefix.is_some() || read.blob.is_some()) && !keys.matched {
                return Err(Stop::new(Kind::NotFound, format!("{field}.request")));
            }
        }
        Ok(EnvBody {
            keys: keys.found,
            skipped: keys.skipped,
            ..EnvBody::default()
        })
    }

    /// Every page of one list, in order.
    fn pages(
        &self,
        run: &Run,
        step: usize,
        names: &Names,
        take: &mut dyn FnMut(&Value) -> Step<()>,
    ) -> Step<()> {
        let field = format!("read.{step}.next");
        let mut seen = BTreeSet::new();
        let mut token = None;
        loop {
            let answer = self.answer(run, step, names, token.as_deref())?;
            take(&answer)?;
            let Some(page) = &self.spec.reads[step].next else {
                return Ok(());
            };
            let next = match page.token.one(&answer) {
                None | Some(Value::Null) => return Ok(()),
                Some(Value::String(next)) if next.is_empty() => return Ok(()),
                Some(Value::String(next)) => next.clone(),
                Some(_) => {
                    return Err(Stop::shape(
                        field,
                        "The next page's token is not text, so the rest of the list cannot be asked for.",
                    ));
                }
            };
            if !seen.insert(next.clone()) {
                return Err(Stop::shape(
                    field,
                    "The vendor sent the same next page twice, so the read would never end.",
                ));
            }
            if seen.len() == MAX_PAGES {
                return Err(Stop::shape(
                    field,
                    format!("The list has more than {MAX_PAGES} pages, and penv stops there."),
                ));
            }
            token = Some(next);
        }
    }

    /// One request of a `[[read]]`, and its good answer.
    fn answer(&self, run: &Run, step: usize, names: &Names, token: Option<&str>) -> Step<Value> {
        let read = &self.spec.reads[step];
        let field = format!("read.{step}");
        let mut url = format!("{}{}", run.base, target(&read.target, names, &field)?);
        let mut body = match &read.body {
            Some(body) => Some(body.render(&mut |n: &str| value_of(names, n, &field))?),
            None => None,
        };
        match (read.next.as_ref().map(|page| &page.into), token, &mut body) {
            (Some(Carry::Query(name)), Some(token), _) => {
                url.push(if url.contains('?') { '&' } else { '?' });
                url.push_str(&format!(
                    "{}={}",
                    encode_literal(name),
                    encode_segment(token)
                ));
            }
            (Some(Carry::Body(name)), Some(token), Some(Value::Object(body))) => {
                body.insert(name.clone(), Value::String(token.to_string()));
            }
            _ => {}
        }
        let mut request = Request {
            step,
            method: read.method,
            url,
            headers: run.headers.clone(),
            body: body.map(|body| body.to_string()),
        };
        if let Some(service) = &self.spec.sign {
            let given = |name: &str| run.given.get(name).map(String::as_str);
            let keys = sigv4::Keys {
                access_key_id: given("access_key_id").unwrap_or_default(),
                secret_access_key: given("secret_access_key").unwrap_or_default(),
                session_token: given("session_token"),
                region: given("region").unwrap_or_default(),
                service,
            };
            sigv4::sign(&mut request, &keys, run.now);
        }
        for (name, value) in &request.headers {
            if value.chars().any(char::is_control) {
                return Err(Stop::new(Kind::Invalid, format!("headers.{name}")).because(
                    format!("The {name} header has a line break or control character in it."),
                    "Remove it from the definition.",
                ));
            }
        }
        let field = format!("{field}.request");
        let response = self
            .host
            .transport
            .send(&request)
            .map_err(|_| Stop::new(Kind::Offline, &field))?;
        let answer = self.accept(&response, &field)?;
        self.partial(read, &answer, &format!("read.{step}.partial"))?;
        Ok(answer)
    }

    /// The JSON of a good answer, or the outcome the status and code stand for.
    fn accept(&self, response: &Response, field: &str) -> Step<Value> {
        let status = response.status;
        if response.body.len() > MAX_BODY {
            let most = MAX_BODY / 1024 / 1024;
            return Err(Stop::shape(
                field,
                format!("The answer is larger than {most} MB, and penv reads no more."),
            )
            .status(status));
        }
        let json = serde_json::from_slice::<Value>(&response.body);
        if status == 200 {
            return json.map_err(|_| Stop::shape(field, "The answer is not JSON.").status(status));
        }
        // 206 is part of an answer, and 202 is none yet.
        if (201..300).contains(&status) {
            return Err(Stop::shape(
                field,
                format!(
                    "{} answered {status}, and only 200 is a full answer.",
                    self.spec.name
                ),
            )
            .status(status));
        }
        if (300..400).contains(&status) {
            return Err(Stop::new(Kind::InvalidResponse, "url")
                .because(
                    format!(
                        "{} answered with a redirect ({status}), and penv follows none.",
                        self.spec.name
                    ),
                    "Use the address it redirects to, if you trust it.",
                )
                .status(status));
        }
        let mapped = json
            .ok()
            .zip(self.spec.error_code.as_ref())
            .and_then(|(json, code)| self.mapped(code.one(&json)?));
        let kind = match (mapped, status) {
            (Some(kind), _) => kind,
            (None, 401) => Kind::Auth,
            (None, 403) => Kind::Denied,
            (None, 404) => Kind::NotFound,
            (None, 429) => Kind::RateLimited,
            (None, 500..) => Kind::Unavailable,
            _ => {
                return Err(Stop::shape(
                    "errors",
                    format!(
                        "{} answered {status}, which means nothing to its definition.",
                        self.spec.name
                    ),
                )
                .status(status));
            }
        };
        Err(Stop::new(kind, "errors").status(status))
    }

    /// `namespace#Code:url` is how AWS writes `Code`.
    fn mapped(&self, code: &Value) -> Option<Kind> {
        let code = match code {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            _ => return None,
        };
        let short = code.rsplit('#').next().unwrap_or_default();
        let short = short.split(':').next().unwrap_or_default();
        let errors = &self.spec.errors;
        errors.get(&code).or_else(|| errors.get(short)).copied()
    }

    /// Any entry fails the read, whether or not it has a code penv knows.
    fn partial(&self, read: &Read, answer: &Value, field: &str) -> Step<()> {
        let Some(pointer) = &read.partial else {
            return Ok(());
        };
        if matches!(pointer.parent().one(answer), None | Some(Value::Null)) {
            return Ok(());
        }
        let split = pointer.rows();
        let codes: Vec<Option<&Value>> = match &split {
            None => vec![pointer.one(answer)],
            Some((rows, code)) => match rows.find(answer) {
                Some(rows) => rows.iter().map(|(_, row)| code.one(row)).collect(),
                None => vec![None],
            },
        };
        if codes.is_empty() {
            return Ok(());
        }
        match codes.into_iter().flatten().find_map(|c| self.mapped(c)) {
            Some(kind) => Err(Stop::new(kind, field)),
            None => Err(Stop::shape(
                field,
                format!("{} could not read every key.", self.spec.name),
            )),
        }
    }

    fn fault(&self, stop: Stop, at: &Address) -> Fault {
        let name = &self.spec.name;
        let at = [&at.org, &at.project, &at.environment];
        let at: Vec<_> = at.into_iter().filter(|part| !part.is_empty()).collect();
        let at = at.iter().map(|part| part.as_str()).collect::<Vec<_>>();
        let at = printable(&at.join("/"));
        let status = stop.status.map(|s| format!(" ({s})")).unwrap_or_default();
        let required = self.spec.credentials.iter().filter(|var| !var.optional);
        let vars = required.map(|var| var.env.as_str()).collect::<Vec<_>>();
        let vars = vars.join(" and ");
        let (code, message, fix) = match stop.kind {
            Kind::NoCredential if self.host.withheld => {
                ("credential_withheld", String::new(), String::new())
            }
            Kind::NoCredential => ("no_credential", String::new(), String::new()),
            Kind::Offline => (
                "offline",
                format!("{name} could not be reached."),
                "Check the network, then try again.".to_string(),
            ),
            Kind::Auth => (
                "auth_refused",
                format!("{name} refused the credential in {vars}{status}."),
                format!("Ask the user for a credential that can read {at}."),
            ),
            Kind::Denied => (
                "env_refused",
                format!("{name} refused to read {at}{status}."),
                format!(
                    "Ask the user to check that the credential in {vars} is valid and can read it."
                ),
            ),
            Kind::NotFound => (
                "unknown_address",
                format!("{name} has nothing at {at}, or hides it from this credential{status}."),
                "Check @penv= and --env, then what the credential can read.".to_string(),
            ),
            Kind::RateLimited => (
                "rate_limited",
                format!("{name} is limiting requests{status}."),
                "Wait a minute, then try again.".to_string(),
            ),
            Kind::Unavailable => (
                "unavailable",
                format!("{name} failed on its side{status}."),
                "Try again later.".to_string(),
            ),
            Kind::InvalidResponse => ("invalid_response", String::new(), String::new()),
            Kind::Invalid => ("invalid_provider_input", String::new(), String::new()),
        };
        let (message, fix) = stop.detail.unwrap_or((message, fix));
        Fault {
            kind: stop.kind,
            status: stop.status,
            field: Some(stop.field),
            words: Some(Box::new(Words { code, message, fix })),
        }
    }
}

impl Provider for Interpreter {
    fn identity(&self, at: &Address) -> Result<Option<String>, Fault> {
        let given = self.given().map_err(|stop| self.fault(stop, at))?;
        let url = self.base(&given).map_err(|stop| self.fault(stop, at))?;
        let values = self
            .spec
            .vars()
            .map(|var| (&var.name, given.get(&var.name)));
        let values: Vec<_> = values.collect();
        let proof = json!([self.spec.slug, self.spec.digest, url, values]);
        Ok(Some(proof.to_string()))
    }

    fn read(&self, ask: &Ask) -> Result<Fetched, Fault> {
        let body = self.fetch(ask).map_err(|stop| self.fault(stop, ask.at))?;
        Ok(Fetched::Body { etag: None, body })
    }
}

#[derive(Default)]
struct Keys {
    found: Vec<CloudKey>,
    seen: BTreeSet<String>,
    skipped: Vec<String>,
    /// Some name fell under `prefix` or `blob`.
    matched: bool,
}

impl Keys {
    /// Reported by name: dropping it in silence would look like a full read.
    fn skip(&mut self, name: &str) {
        self.skipped.push(printable(name));
    }

    fn add(&mut self, name: &str, value: Option<String>, field: &str) -> Step<()> {
        if !self.seen.insert(name.to_string()) {
            return Err(Stop::shape(
                format!("{field}.name"),
                "Two entries have the same key, and penv does not choose between them.",
            ));
        }
        self.found.push(CloudKey {
            path: String::new(),
            name: name.to_string(),
            kind: None,
            version: None,
            schema: None,
            value,
            updated_at: None,
            redacted: false,
        });
        Ok(())
    }

    /// One entry under its full name: a key, a blob of keys, or neither.
    fn take(&mut self, read: &Read, name: &str, row: &Value, only: &Only, field: &str) -> Step<()> {
        match only.fit(name) {
            Fit::Dropped => return Ok(()),
            // Checked first: an error may show a key's name, never what else was found there.
            Fit::Key(name) if !is_identifier(name) => self.skip(name),
            Fit::Key(name) => self.add(name, value(read, name, row, field)?, field)?,
            Fit::Blob => {
                let text = value(read, name, row, field)?;
                let object = text.and_then(|text| serde_json::from_str::<Value>(&text).ok());
                let Some(Value::Object(object)) = object else {
                    return Err(Stop::shape(
                        format!("{field}.blob"),
                        "The secret at blob is not a JSON object of keys.",
                    ));
                };
                for (name, value) in &object {
                    if is_identifier(name) {
                        self.add(name, scalar(name, value, field)?, field)?;
                    } else {
                        self.skip(name);
                    }
                }
            }
        }
        self.matched = true;
        Ok(())
    }
}

/// Which names `prefix` and `blob` keep.
struct Only {
    prefix: Option<String>,
    blob: Option<String>,
}

enum Fit<'a> {
    /// The name with the prefix cut off.
    Key(&'a str),
    Blob,
    Dropped,
}

impl Only {
    fn new(read: &Read, names: &Names, field: &str) -> Step<Only> {
        let text = |template: &Option<Template>| -> Step<Option<String>> {
            template
                .as_ref()
                .map(|t| t.render(str::to_string, |n| value_of(names, n, field)))
                .transpose()
        };
        Ok(Only {
            prefix: text(&read.prefix)?,
            blob: text(&read.blob)?,
        })
    }

    fn fit<'a>(&self, name: &'a str) -> Fit<'a> {
        if self.blob.as_deref() == Some(name) {
            return Fit::Blob;
        }
        match &self.prefix {
            Some(prefix) => name
                .strip_prefix(prefix.as_str())
                .map_or(Fit::Dropped, Fit::Key),
            None if self.blob.is_some() => Fit::Dropped,
            None => Fit::Key(name),
        }
    }
}

fn rows<'v>(
    pattern: &'v Pointer,
    answer: &'v Value,
    field: &str,
) -> Step<Vec<(Path<'v>, &'v Value)>> {
    let nothing = "The answer has nothing where this points.";
    pattern
        .find(answer)
        .ok_or_else(|| Stop::shape(field, nothing))
}

fn collect(read: &Read, answer: &Value, only: &Only, field: &str, keys: &mut Keys) -> Step<()> {
    let Some(pattern) = &read.keys else {
        return Ok(());
    };
    for (path, row) in rows(pattern, answer, &format!("{field}.keys"))? {
        let name = match &read.name {
            None => path.last(),
            Some(at) => match at.one(row) {
                Some(Value::String(name)) => name.clone(),
                _ => {
                    return Err(Stop::shape(
                        format!("{field}.name"),
                        "An entry has no name where name points.",
                    ));
                }
            },
        };
        keys.take(read, &name, row, only, field)?;
    }
    Ok(())
}

/// What a match of `each` is called, by the request that reads it and as a key.
fn item(read: &Read, row: &Value, field: &str) -> Step<String> {
    let text = read.item.as_ref().map_or(Some(row), |at| at.one(row));
    let Some(Value::String(text)) = text else {
        return Err(Stop::shape(
            field,
            "An entry of the list has no text where item points.",
        ));
    };
    let item = match &read.after {
        Some(after) => text.rsplit_once(after.as_str()).map(|(_, item)| item),
        None => Some(text.as_str()),
    };
    let item = item.filter(|item| !item.is_empty());
    item.map(str::to_string)
        .ok_or_else(|| Stop::shape(field, "An entry of the list has nothing behind after."))
}

/// The text at `value`, or `None` when the vendor lists the key without one.
fn value(read: &Read, name: &str, row: &Value, field: &str) -> Step<Option<String>> {
    match read.hidden.as_ref().and_then(|at| at.one(row)) {
        None | Some(Value::Null | Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Ok(None),
        Some(_) => {
            return Err(Stop::shape(
                format!("{field}.hidden"),
                format!(
                    "{name} is neither hidden nor shown: hidden does not point at true or false."
                ),
            ));
        }
    }
    let Some(value) = read.value.as_ref().map_or(Some(row), |at| at.one(row)) else {
        return Ok(None);
    };
    if !read.base64 {
        return scalar(name, value, field);
    }
    let bad = || {
        Stop::shape(
            format!("{field}.decode"),
            format!("{name} is not text in base64."),
        )
    };
    match value {
        Value::Null => Ok(None),
        Value::String(text) => {
            let text = b64::decode(text).and_then(|bytes| String::from_utf8(bytes).ok());
            text.map(Some).ok_or_else(bad)
        }
        _ => Err(bad()),
    }
}

/// Listed with no value: null and nested.
fn scalar(name: &str, value: &Value, field: &str) -> Step<Option<String>> {
    Ok(match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        // Parsing rewrites it: 1.10 would come back as 1.1.
        Value::Number(_) => {
            return Err(
                Stop::new(Kind::InvalidResponse, format!("{field}.value")).because(
                    format!("{name} is a number penv cannot copy exactly."),
                    "Ask the user to store it as text.",
                ),
            );
        }
        _ => None,
    })
}

fn captured(from: &Pointer, answer: &Value, name: &str, field: &str) -> Step<String> {
    let found = from.find(answer).unwrap_or_default();
    match found.as_slice() {
        [] => Err(Stop::new(Kind::NotFound, field)),
        [(_, Value::String(id))] if !id.is_empty() => Ok(id.clone()),
        [_] => Err(Stop::shape(field, format!("{name} is not text."))),
        _ => Err(Stop::shape(
            field,
            format!("More than one thing matches {name}, and penv does not choose between them."),
        )),
    }
}

fn value_of(names: &Names, name: &str, field: &str) -> Step<String> {
    names.get(name).cloned().ok_or_else(|| {
        Stop::new(Kind::Invalid, field).because(
            format!("{name} has no value here."),
            "Set the variable it comes from.",
        )
    })
}

/// The path and query, with every value encoded for the half it lands in.
fn target(template: &Template, names: &Names, field: &str) -> Step<String> {
    let mut out = String::new();
    let mut query = false;
    for part in template.parts() {
        match part {
            Part::Text(text) => {
                query |= text.contains('?');
                out.push_str(&encode_literal(text));
            }
            Part::Name(name) => {
                let value = value_of(names, name, field)?;
                if query {
                    out.push_str(&encode_segment(&value));
                    continue;
                }
                // Only a project spans segments; its parts were checked already.
                let segments: Vec<_> = if name == "project" {
                    value.split('/').collect()
                } else {
                    vec![value.as_str()]
                };
                if segments.iter().any(|s| s.bytes().all(|b| b == b'.')) {
                    return Err(Stop::shape(
                        field,
                        format!("{name} cannot be one part of a path."),
                    ));
                }
                let segments: Vec<_> = segments.into_iter().map(encode_segment).collect();
                out.push_str(&segments.join("/"));
            }
        }
    }
    Ok(out)
}

fn address(ask: &Ask) -> Step<Names> {
    let good = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphanumeric())
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._- ".contains(c))
    };
    let at = ask.at;
    if !(at.org.is_empty() || good(&at.org))
        || !at.project.split('/').all(good)
        || !good(ask.environment)
    {
        return Err(Stop::new(Kind::Invalid, "read").because(
            "A part of the address has a character penv does not send.",
            "Start each part with a letter or digit, and use only letters, digits, '.', '_', '-' and spaces.",
        ));
    }
    Ok([
        ("org".to_string(), at.org.clone()),
        ("project".to_string(), at.project.clone()),
        ("environment".to_string(), ask.environment.to_string()),
    ]
    .into())
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
