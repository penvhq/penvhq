use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::api::{checked_base_url, encode_segment};
use penv_cloud::error::printable;
use penv_cloud::{Address, CloudKey, EnvBody, Fetched};
use serde_json::Value;

use crate::pointer::{self, Pointer};
use crate::provider::{Ask, Fault, Host, Kind, Provider, Request, Response, Words};
use crate::sigv4;
use crate::spec::{Read, Spec, Var};
use crate::template::{Part, Template, encode_literal};

/// A vendor that keeps answering with a next page never ends otherwise.
const MAX_PAGES: usize = 1000;
/// Above this a JSON number has already lost digits.
const EXACT: f64 = 9_007_199_254_740_992.0;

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

    fn env(&self, var: &Var) -> Option<&str> {
        let value = self.host.env.get(&var.env)?;
        (!value.is_empty()).then_some(value)
    }

    /// Every value the environment gives, by placeholder name.
    fn given(&self) -> Step<BTreeMap<String, String>> {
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
                !vars
                    .iter()
                    .any(|v| v.env == *env && url.contains(&v.name.as_str()))
            });
        }
        if !lost.is_empty() {
            let lost = lost.join(" and ");
            return Err(Stop::new(Kind::Invalid, "setting").because(
                format!("{name} needs {lost}, and it is not set."),
                format!("Set {lost}."),
            ));
        }
        Ok(self
            .spec
            .credentials
            .iter()
            .chain(&self.spec.settings)
            .filter_map(|var| Some((var.name.clone(), self.env(var)?.to_string())))
            .collect())
    }

    fn base(&self, given: &BTreeMap<String, String>) -> Step<String> {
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
        if url.contains(|c: char| c.is_whitespace() || c.is_control() || "?#\\".contains(c)) {
            return Err(bad(format!(
                "The address of {} is not a plain URL.",
                self.spec.name
            )));
        }
        // Its error quotes the URL, so it is replaced.
        checked_base_url(&url).map_err(|_| {
            bad(format!(
                "The address of {} is not https, and a credential only travels over https.",
                self.spec.name
            ))
        })
    }

    fn headers(&self, given: &BTreeMap<String, String>) -> Step<Vec<(String, String)>> {
        let mut out = Vec::new();
        for (name, template) in &self.spec.headers {
            // An optional value that is not set leaves its whole header out.
            let value = template.render(str::to_string, |n| given.get(n).cloned().ok_or(()));
            let Ok(value) = value else { continue };
            if value.chars().any(char::is_control) {
                return Err(Stop::new(Kind::Invalid, format!("headers.{name}")).because(
                    format!(
                        "A value for the {name} header has a line break or control character in it."
                    ),
                    "Set the variable again without the trailing newline.",
                ));
            }
            out.push((name.clone(), value));
        }
        Ok(out)
    }

    fn fetch(&self, ask: &Ask) -> Step<EnvBody> {
        let mut names = address(ask)?;
        if ask.at.org.is_empty() && self.spec.uses("org") {
            return Err(Stop::new(Kind::Invalid, "read").because(
                format!("{} needs two parts in its address.", self.spec.name),
                format!("Write # @penv={}:<org>/<project>.", self.spec.slug),
            ));
        }
        let given = self.given()?;
        let base = self.base(&given)?;
        let headers = self.headers(&given)?;
        // Credentials stay out of `names`, which is what a request is built from.
        for setting in &self.spec.settings {
            if let Some(value) = given.get(&setting.name) {
                names.insert(setting.name.clone(), value.clone());
            }
        }

        let send = |method, url: String, body: Option<String>, field: &str| -> Step<Value> {
            let mut request = Request {
                method,
                url,
                headers: headers.clone(),
                body,
            };
            if let Some(service) = &self.spec.sign {
                let given = |name: &str| given.get(name).map(String::as_str);
                let keys = sigv4::Keys {
                    access_key_id: given("access_key_id").unwrap_or_default(),
                    secret_access_key: given("secret_access_key").unwrap_or_default(),
                    session_token: given("session_token"),
                    region: given("region").unwrap_or_default(),
                    service,
                };
                sigv4::sign(&mut request, &keys, ask.now);
            }
            let response = self
                .host
                .transport
                .send(&request)
                .map_err(|_| Stop::new(Kind::Offline, field))?;
            self.accept(&response, field)
        };

        let mut keys = Keys::default();
        for (i, read) in self.spec.reads.iter().enumerate() {
            let field = format!("read.{i}");
            let url = format!("{base}{}", target(&read.target, &names, &field)?);
            let request = format!("{field}.request");
            let mut body = match &read.body {
                Some(body) => Some(body.render(&mut |n: &str| value_of(&names, n, &field))?),
                None => None,
            };
            let mut tokens = BTreeSet::new();
            loop {
                let text = body.as_ref().map(Value::to_string);
                let answer = send(read.method, url.clone(), text, &request)?;
                self.partial(read, &answer, &field)?;
                for (name, from) in &read.capture {
                    let at = format!("{field}.capture");
                    names.insert(name.clone(), captured(from, &answer, name, &at)?);
                }
                if read.keys.is_some() {
                    collect(read, &answer, &names, &field, &mut keys)?;
                }
                let Some((name, token)) = next_page(read, &answer) else {
                    break;
                };
                if !tokens.insert(token.clone()) || tokens.len() > MAX_PAGES {
                    return Err(Stop::shape(
                        format!("{field}.next"),
                        "The vendor sent the same next page twice, so the read would never end.",
                    ));
                }
                if let Some(Value::Object(body)) = &mut body {
                    body.insert(name.to_string(), Value::String(token));
                }
            }
            // A namespace made of name prefixes exists only through its secrets.
            if (read.prefix.is_some() || read.blob.is_some()) && !keys.matched {
                return Err(Stop::new(Kind::NotFound, request));
            }
        }
        Ok(EnvBody {
            keys: keys.found,
            skipped: keys.skipped,
            ..EnvBody::default()
        })
    }

    /// The JSON of a good answer, or the outcome the status and code stand for.
    fn accept(&self, response: &Response, field: &str) -> Step<Value> {
        let status = response.status;
        let json = serde_json::from_slice::<Value>(&response.body);
        if (200..300).contains(&status) {
            return json.map_err(|_| Stop::shape(field, "The answer is not JSON.").status(status));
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

    fn partial(&self, read: &Read, answer: &Value, field: &str) -> Step<()> {
        let codes = read.partial.as_ref().and_then(|p| p.find(answer));
        let codes = codes.unwrap_or_default();
        let field = format!("{field}.partial");
        match codes.iter().find_map(|(_, code)| self.mapped(code)) {
            Some(kind) => Err(Stop::new(kind, field)),
            None if !codes.is_empty() => Err(Stop::shape(
                field,
                format!("{} could not read every key.", self.spec.name),
            )),
            None => Ok(()),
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
        let mut proof = self.spec.slug.clone();
        for var in &self.spec.credentials {
            let value = given.get(&var.name).map_or("", String::as_str);
            proof.push_str(&format!(":{}:{value}", value.len()));
        }
        Ok(Some(proof))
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
    fn add(&mut self, name: &str, value: Option<&Value>, field: &str) -> Step<()> {
        if !is_identifier(name) {
            self.skipped.push(printable(name));
            return Ok(());
        }
        if !self.seen.insert(name.to_string()) {
            return Err(Stop::shape(
                format!("{field}.name"),
                "Two entries have the same key, and penv does not choose between them.",
            ));
        }
        let value = match value {
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Bool(b)) => Some(b.to_string()),
            Some(Value::Number(n)) => {
                let exact = n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.abs() < EXACT);
                if !exact {
                    return Err(Stop::shape(
                        format!("{field}.value"),
                        format!("{name} is a number too large to copy exactly."),
                    ));
                }
                Some(n.to_string())
            }
            // Listed, with no value: null, absent or nested.
            _ => None,
        };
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
}

fn collect(
    read: &Read,
    answer: &Value,
    names: &BTreeMap<String, String>,
    field: &str,
    keys: &mut Keys,
) -> Step<()> {
    let Some(pattern) = &read.keys else {
        return Ok(());
    };
    let rows = pattern.find(answer).ok_or_else(|| {
        Stop::shape(
            format!("{field}.keys"),
            "The answer has nothing where keys points.",
        )
    })?;
    let text = |template: &Option<Template>| -> Step<Option<String>> {
        template
            .as_ref()
            .map(|t| t.render(str::to_string, |n| value_of(names, n, field)))
            .transpose()
    };
    let (prefix, blob) = (text(&read.prefix)?, text(&read.blob)?);
    for (path, row) in rows {
        let name = match &read.name {
            None if path.is_empty() => continue,
            None => pointer::last(&path),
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
        let value = read.value.as_ref().map_or(Some(row), |at| at.one(row));
        if blob.as_ref() == Some(&name) {
            keys.matched = true;
            let object = value
                .and_then(Value::as_str)
                .and_then(|text| serde_json::from_str::<Value>(text).ok());
            let Some(Value::Object(object)) = object else {
                return Err(Stop::shape(
                    format!("{field}.blob"),
                    "The secret at blob is not a JSON object of keys.",
                ));
            };
            for (name, value) in &object {
                keys.add(name, Some(value), field)?;
            }
        } else if let Some(rest) = prefix.as_ref().and_then(|p| name.strip_prefix(p.as_str())) {
            keys.matched = true;
            keys.add(rest, value, field)?;
        } else if prefix.is_none() && blob.is_none() {
            keys.add(&name, value, field)?;
        }
    }
    Ok(())
}

fn next_page<'r>(read: &'r Read, answer: &Value) -> Option<(&'r str, String)> {
    let name = read.next.as_deref()?;
    let token = answer.get(name)?.as_str()?;
    (!token.is_empty()).then(|| (name, token.to_string()))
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

fn value_of(names: &BTreeMap<String, String>, name: &str, field: &str) -> Step<String> {
    names.get(name).cloned().ok_or_else(|| {
        Stop::new(Kind::Invalid, field).because(
            format!("{name} has no value here."),
            "Set the variable it comes from.",
        )
    })
}

/// The path and query, with every value encoded for the half it lands in.
fn target(template: &Template, names: &BTreeMap<String, String>, field: &str) -> Step<String> {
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

fn address(ask: &Ask) -> Step<BTreeMap<String, String>> {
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

/// One DNS label: a setting never reaches past the suffix the file fixes.
fn is_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
