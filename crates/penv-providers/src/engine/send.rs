//! One request, the pages of a list, and what a bad answer means.

use std::collections::BTreeSet;
use std::rc::Rc;

use serde_json::{Value, json};

use super::parse;
use super::setup::Session;
use super::{Fallible, Names, Stop, fill};
use crate::pointer::{Path, Pointer};
use crate::provider::{Kind, MAX_BODY, Request, Response};
use crate::sigv4;
use crate::spec::{Call, Http, NextPage, Step};

/// A vendor that keeps answering with a next page never ends otherwise.
const MAX_PAGES: usize = 1000;

/// What a list's entries are found and told apart by.
pub struct Rows<'a> {
    pub at: &'a Pointer,
    /// Their names, by the pointer inside each. Absent: the member's own name.
    pub names: Option<&'a Pointer>,
    /// The field that says where they are.
    pub field: String,
    /// A null list is an empty one.
    pub null_is_empty: bool,
}

impl Rows<'_> {
    pub(super) fn entries<'v>(&'v self, answer: &'v Value) -> Fallible<Vec<(Path<'v>, &'v Value)>> {
        if self.null_is_empty && self.at.parent().one(answer) == Some(&Value::Null) {
            return Ok(Vec::new());
        }
        let found = self.at.find(answer);
        found.ok_or_else(|| Stop::shape(&self.field, "The answer has nothing where this points."))
    }

    /// One name for each entry of an answer.
    fn read(&self, answer: &Value) -> Fallible<Vec<String>> {
        let found = self.entries(answer)?;
        let name = |(path, row): (Path, &Value)| match self.names {
            Some(at) => at.one(row).map(Value::to_string).unwrap_or_default(),
            None => path.last(),
        };
        Ok(found.into_iter().map(name).collect())
    }
}

/// Which page a request asks for.
pub(super) enum Page {
    First,
    Token(Value),
    At(String),
}

pub const CONTENT_TYPE: &str = "Content-Type";

impl Session<'_> {
    /// Every answer of a step that is asked once: its pages in order. A step
    /// that was asked before in this command is not asked again.
    pub(super) fn answers(
        &self,
        step: &Step,
        names: &Names,
        rows: Option<Rows>,
    ) -> Fallible<Rc<Vec<Value>>> {
        let http = match &step.call {
            Call::Http(http) => http,
            Call::Program(words) => return Ok(Rc::new(vec![self.run(step, words)?])),
        };
        let first = self.request(step, http, names, &Page::First)?;
        let key = json!([
            first.method,
            first.url,
            first.headers,
            first.body,
            format!("{:?}", step.next),
            rows.as_ref()
                .map(|rows| format!("{:?} {:?}", rows.at, rows.names)),
        ]);
        let key = key.to_string();
        let asked = self
            .asked
            .borrow()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, a)| a.clone());
        if let Some(asked) = asked {
            for answer in asked.iter() {
                self.checked(step, answer)?;
            }
            return Ok(asked);
        }
        let answers = match (&step.next, &rows) {
            (Some(NextPage::Numbered), Some(rows)) => self.numbered(step, http, names, rows)?,
            (Some(NextPage::Token(at)), _) => self.followed(step, http, names, at, false)?,
            (Some(NextPage::Url(at)), _) => self.followed(step, http, names, at, true)?,
            _ => vec![self.ask(step, http, names, &Page::First)?],
        };
        let answers = Rc::new(answers);
        self.asked.borrow_mut().push((key, answers.clone()));
        Ok(answers)
    }

    /// One request that belongs to one variable, and its good answer.
    pub(super) fn answer(&self, step: &Step, names: &Names) -> Fallible<Value> {
        match &step.call {
            Call::Http(http) => self.ask(step, http, names, &Page::First),
            Call::Program(words) => self.run(step, words),
        }
    }

    /// Pages by token or by address, until an answer has none.
    fn followed(
        &self,
        step: &Step,
        http: &Http,
        names: &Names,
        at: &Pointer,
        by_address: bool,
    ) -> Fallible<Vec<Value>> {
        let field = format!("{}.NextPage", step.field);
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut page = Page::First;
        loop {
            let answer = self.ask(step, http, names, &page)?;
            let next = at.one(&answer).cloned();
            out.push(answer);
            let next = match next {
                None | Some(Value::Null) => return Ok(out),
                Some(Value::String(next)) if next.is_empty() => return Ok(out),
                Some(next) => next,
            };
            if !seen.insert(next.to_string()) {
                return Err(Stop::shape(
                    field,
                    "The vendor sent the same next page twice, so the read would never end.",
                ));
            }
            if seen.len() == MAX_PAGES {
                return Err(too_many(field));
            }
            page = match next {
                Value::String(next) if by_address => {
                    if !same_origin(&self.base, &next) {
                        return Err(Stop::shape(
                            field,
                            "The next page is at another address than the first, so penv does not send the credential there.",
                        ));
                    }
                    Page::At(next)
                }
                Value::String(_) => Page::Token(next),
                Value::Number(n) if !by_address && (n.is_i64() || n.is_u64()) => {
                    Page::Token(Value::Number(n))
                }
                _ => {
                    return Err(Stop::shape(
                        field,
                        if by_address {
                            "The next page is not an address, so the rest of the list cannot be asked for."
                        } else {
                            "The next page's token is not text, so the rest of the list cannot be asked for."
                        },
                    ));
                }
            };
        }
    }

    /// Pages 2, 3 and on until one is empty. A key that moves between pages
    /// while penv reads could be missed, so the whole list is read twice.
    fn numbered(
        &self,
        step: &Step,
        http: &Http,
        names: &Names,
        rows: &Rows,
    ) -> Fallible<Vec<Value>> {
        let field = format!("{}.NextPage", step.field);
        let all = || -> Fallible<(Vec<Value>, Vec<String>)> {
            let mut out = vec![self.ask(step, http, names, &Page::First)?];
            let mut found = rows.read(&out[0])?;
            let mut more = !found.is_empty();
            while more {
                let number = out.len() + 1;
                if number > MAX_PAGES {
                    return Err(too_many(field.clone()));
                }
                let answer = self.ask(step, http, names, &Page::Token(number.into()))?;
                let read = rows.read(&answer)?;
                more = !read.is_empty();
                if more && out.last() == Some(&answer) {
                    return Err(Stop::shape(
                        field.clone(),
                        "The vendor sent the same page twice, so the read would never end.",
                    ));
                }
                found.extend(read);
                out.push(answer);
            }
            found.sort();
            Ok((out, found))
        };
        let (answers, first) = all()?;
        if answers.len() > 1 {
            let (_, second) = all()?;
            if first != second {
                return Err(Stop::new(Kind::InvalidResponse, field).because(
                    "The list changed while penv read it.",
                    "Run the command again.",
                ));
            }
        }
        Ok(answers)
    }

    /// One request and its good answer.
    fn ask(&self, step: &Step, http: &Http, names: &Names, page: &Page) -> Fallible<Value> {
        let request = self.request(step, http, names, page)?;
        let field = format!("{}.Request", step.field);
        let response = self.exchange(&request, &field)?;
        let answer = self.accept(&response, &field)?;
        self.checked(step, &answer)?;
        Ok(answer)
    }

    pub(super) fn exchange(&self, request: &Request, field: &str) -> Fallible<Response> {
        let sent = self.of.host.transport.send(request);
        sent.map_err(|_| Stop::new(Kind::Offline, field))
    }

    fn request(&self, step: &Step, http: &Http, names: &Names, page: &Page) -> Fallible<Request> {
        self.request_for(step, http, names, page, None)
    }

    /// `rows`: the variables of a body that repeats, and the names that repeat it.
    pub(super) fn request_for(
        &self,
        step: &Step,
        http: &Http,
        names: &Names,
        page: &Page,
        rows: Option<(&[Names], &BTreeSet<String>)>,
    ) -> Fallible<Request> {
        let mut paged;
        let names = match page {
            Page::Token(token) => {
                paged = names.clone();
                paged.insert(fill::PAGE.to_string(), token.clone());
                &paged
            }
            _ => names,
        };
        let field = |word: &str| format!("{}.{word}", step.field);
        let url = match page {
            Page::At(url) => url.clone(),
            _ => format!(
                "{}{}",
                self.base,
                fill::target(http, names, &field("Request"))?
            ),
        };
        let body = match (&http.body, rows) {
            (Some(body), Some((rows, each))) => {
                Some(fill::bodies(body, names, rows, each, &field("Body"))?)
            }
            (Some(body), None) => fill::body(body, names, &field("Body"))?,
            (None, _) => None,
        };
        let mut headers = self.headers(step, names)?;
        // A file names its own type only where the vendor wants another one.
        let typed = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(CONTENT_TYPE));
        if body.is_some() && !typed {
            headers.push((CONTENT_TYPE.into(), "application/json".into()));
        }
        let mut request = Request {
            step: step.field.clone(),
            method: http.method,
            url,
            headers,
            body: body.map(|body| body.to_string()),
        };
        if let Some(service) = &self.of.spec.sign {
            let given = |name: &str| self.given.get(name).map(String::as_str);
            let keys = sigv4::Keys {
                access_key_id: given("access_key_id").unwrap_or_default(),
                secret_access_key: given("secret_access_key").unwrap_or_default(),
                session_token: given("session_token"),
                region: given("region").unwrap_or_default(),
                service,
            };
            sigv4::sign(&mut request, &keys, self.now);
        }
        Ok(request)
    }

    /// The JSON of a good answer, or the outcome the status and code stand for.
    pub(super) fn accept(&self, response: &Response, field: &str) -> Fallible<Value> {
        let status = response.status;
        if response.body.len() > MAX_BODY {
            let most = MAX_BODY / 1024 / 1024;
            return Err(Stop::shape(
                field,
                format!("The answer is larger than {most} MB, and penv reads no more."),
            )
            .status(status));
        }
        let answer = parse::json(&response.body);
        if status == 200 {
            return answer.map_err(|why| not_read(why, field).status(status));
        }
        // 206 is part of an answer, and 202 is none yet.
        if (201..300).contains(&status) {
            return Err(Stop::shape(
                field,
                format!(
                    "{} answered {status}, and only 200 is a full answer.",
                    self.of.spec.title
                ),
            )
            .status(status));
        }
        if (300..400).contains(&status) {
            return Err(Stop::new(Kind::InvalidResponse, "Url")
                .because(
                    format!(
                        "{} answered with a redirect ({status}), and penv follows none.",
                        self.of.spec.title
                    ),
                    "Use the address it redirects to, if you trust it.",
                )
                .status(status));
        }
        let mapped = answer
            .ok()
            .zip(self.of.spec.error_code.as_ref())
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
                    "Errors",
                    format!(
                        "{} answered {status}, which means nothing to its definition.",
                        self.of.spec.title
                    ),
                )
                .status(status));
            }
        };
        Err(Stop::new(kind, "Errors").status(status))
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
        let errors = &self.of.spec.errors;
        errors.get(&code).or_else(|| errors.get(short)).copied()
    }

    /// `FailIfFound`, whether or not what it finds has a code penv knows.
    pub(super) fn checked(&self, step: &Step, answer: &Value) -> Fallible<()> {
        for pointer in &step.fail_if_found {
            let field = format!("{}.FailIfFound", step.field);
            let Some(codes) = found(pointer, answer) else {
                continue;
            };
            return match codes.into_iter().find_map(|code| self.mapped(code)) {
                Some(kind) => Err(Stop::new(kind, field)),
                None => Err(Stop::shape(
                    field,
                    format!(
                        "{} answered with something this file says penv must not pass over.",
                        self.of.spec.title
                    ),
                )),
            };
        }
        Ok(())
    }
}

/// `why` is one of [`super::parse`]'s.
pub(super) fn not_read(why: &str, field: &str) -> Stop {
    Stop::shape(field, format!("The answer {why}."))
}

fn too_many(field: String) -> Stop {
    Stop::shape(
        field,
        format!("The list has more than {MAX_PAGES} pages, and penv stops there."),
    )
}

/// What a FailIfFound points at, or `None` when nothing is there. With a `*`,
/// any entry counts, even one where the field is absent.
fn found<'v>(pointer: &Pointer, answer: &'v Value) -> Option<Vec<&'v Value>> {
    let Some((rows, rest)) = pointer.rows() else {
        let value = pointer.one(answer)?;
        let nothing = match value {
            Value::Null | Value::Bool(false) => true,
            Value::Number(n) => n.as_f64() == Some(0.0),
            Value::String(text) => text.is_empty(),
            Value::Array(items) => items.is_empty(),
            _ => false,
        };
        return (!nothing).then(|| vec![value]);
    };
    match rows.parent().one(answer) {
        None | Some(Value::Null) => return None,
        // Neither a list nor an object: something is there, in a shape nobody expected.
        Some(Value::Array(_) | Value::Object(_)) => {}
        Some(value) => return Some(vec![value]),
    }
    let rows = rows.every(answer);
    if rows.is_empty() {
        return None;
    }
    Some(rows.into_iter().filter_map(|row| rest.one(row)).collect())
}

/// Whether a page's address is on the host the first one was. A credential goes
/// nowhere else.
fn same_origin(base: &str, next: &str) -> bool {
    let odd = |c: char| !c.is_ascii_graphic() || "\\#".contains(c);
    if next.contains(odd) {
        return false;
    }
    matches!((origin(base), origin(next)), (Some(a), Some(b)) if a == b)
}

/// The scheme, host and port of an address that names no user.
fn origin(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let host = rest.split(['/', '?']).next()?;
    if host.is_empty() || host.contains(['@', '%']) {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let port = host
        .rsplit_once(':')
        .filter(|(_, port)| !port.contains(']'));
    let (host, port) = match port {
        Some((host, port)) => (host.to_string(), port.to_string()),
        None => (host, String::new()),
    };
    let port = match (scheme.as_str(), port.as_str()) {
        ("https", "") => "443".to_string(),
        ("http", "") => "80".to_string(),
        _ => port,
    };
    Some((scheme, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_next_page_stays_on_the_first_ones_host() {
        let base = "https://api.vendor.example/2.0";
        for next in [
            "https://api.vendor.example/2.0/list?page=2",
            "https://API.vendor.example:443/list",
            "HTTPS://api.vendor.example?page=2",
        ] {
            assert!(same_origin(base, next), "{next}");
        }
        for next in [
            "http://api.vendor.example/list",
            "https://api.vendor.example:8443/list",
            "https://api.vendor.example.evil.example/list",
            "https://evil.example/list",
            "https://api.vendor.example@evil.example/list",
            "https://user@api.vendor.example/list",
            "https://evil.example\\@api.vendor.example/list",
            "https://api.vendor.example\\.evil.example/",
            "//api.vendor.example/list",
            "/list?page=2",
            "https://api.vendor.example/a b",
            "https://api.vendor.example/a#b",
            "https://",
            "2",
        ] {
            assert!(!same_origin(base, next), "{next}");
        }
        assert!(same_origin(
            "http://127.0.0.1:4646",
            "http://127.0.0.1:4646/x"
        ));
        assert!(same_origin("http://[::1]:4646", "http://[::1]:4646/x"));
        assert!(!same_origin("http://[::1]:4646", "http://[::1]/x"));
    }

    #[test]
    fn what_counts_as_found() {
        let is = |pointer: &str, answer: Value| {
            found(&Pointer::parse(pointer).unwrap(), &answer).is_some()
        };
        for nothing in [
            json!(null),
            json!(false),
            json!(0),
            json!(0.0),
            json!(""),
            json!([]),
        ] {
            assert!(!is("/x", json!({ "x": nothing })), "{nothing}");
        }
        for one in [json!(true), json!(1), json!("a"), json!([0]), json!({})] {
            assert!(is("/x", json!({ "x": one })), "{one}");
        }
        assert!(!is("/x", json!({})));
        for nothing in [
            json!({}),
            json!({"x": null}),
            json!({"x": []}),
            json!({"x": {}}),
        ] {
            assert!(!is("/x/*", nothing.clone()) && !is("/x/*/code", nothing));
        }
        // Any entry counts, even when the field in it is empty or absent.
        for one in [
            json!([{}]),
            json!([{"code": ""}]),
            json!([null]),
            json!({"a": 1}),
            json!("odd"),
        ] {
            assert!(is("/x/*/code", json!({ "x": one })), "{one}");
        }
        assert!(is("/x/*/y/*", json!({"x": [{}, {"y": [0]}]})));
        assert!(!is("/x/*/y/*", json!({"x": [{}, {"y": []}]})));
    }
}
