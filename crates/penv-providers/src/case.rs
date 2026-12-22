use std::collections::BTreeMap;

use penv_cloud::Address;
use toml::de::DeTable;

use crate::diagnostic::{Diagnostic, Position};
use crate::provider::Kind;
use crate::reader::{Node, Reader};
use crate::spec::outcomes;
use crate::template::{Part, Template};

/// One recorded conversation with the vendor, and what penv must make of it.
pub struct Case {
    /// `None`: assumed, with no vendor page behind it.
    pub source: Option<String>,
    pub at: Address,
    pub exchanges: Vec<Exchange>,
    pub expect: Expect,
    pub expect_at: Position,
    /// Every name the responses quote, at its first line.
    lines: BTreeMap<String, Position>,
}

pub struct Exchange {
    pub at: Position,
    pub request: Template,
    pub headers: Option<Vec<(String, Template, Position)>>,
    pub body: Option<Template>,
    pub status: u16,
    pub response: Template,
}

pub enum Expect {
    Values {
        values: Vec<String>,
        unset: Vec<String>,
    },
    Outcome(Kind),
}

/// What a placeholder in a case stands for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Planted {
    Fake(String),
    Decoy(String),
}

impl Planted {
    /// `fake.KEY`, `decoy.KEY`, and `| json` for a string inside JSON inside JSON.
    pub fn parse(text: &str) -> Option<(Planted, bool)> {
        let (name, json) = match text.split_once('|') {
            Some((name, filter)) if filter.trim() == "json" => (name.trim(), true),
            Some(_) => return None,
            None => (text, false),
        };
        let (kind, key) = name.split_once('.')?;
        let good = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        match kind {
            "fake" if good => Some((Planted::Fake(key.into()), json)),
            "decoy" if good => Some((Planted::Decoy(key.into()), json)),
            _ => None,
        }
    }

    pub fn placeholder(&self) -> String {
        match self {
            Planted::Fake(key) => format!("{{{{ fake.{key} }}}}"),
            Planted::Decoy(key) => format!("{{{{ decoy.{key} }}}}"),
        }
    }
}

impl Case {
    pub fn parse(file: &str, text: &str) -> Result<Case, Vec<Diagnostic>> {
        let mut reader = Reader::new(file, text);
        let case = reader.root().and_then(|root| {
            let mut case = case(&mut reader, &root)?;
            case.lines = lines(text, &root);
            Some(case)
        });
        match case {
            Some(case) if reader.found.is_empty() => Ok(case),
            _ => Err(reader.found),
        }
    }

    /// The line of a response that names `key`.
    pub fn line_of(&self, key: &str) -> Option<Position> {
        self.lines.get(key).copied()
    }

    pub fn planted(&self) -> Vec<Planted> {
        let templates = self.exchanges.iter().flat_map(|exchange| {
            let headers = exchange.headers.iter().flatten().map(|(_, value, _)| value);
            [&exchange.request, &exchange.response]
                .into_iter()
                .chain(headers)
                .chain(&exchange.body)
        });
        templates
            .flat_map(Template::names)
            .filter_map(|name| Some(Planted::parse(name)?.0))
            .collect()
    }
}

fn case<'a>(reader: &mut Reader<'a>, root: &DeTable<'a>) -> Option<Case> {
    let top = Position::START;
    reader.known(root, "a case", &["source", "address", "exchange", "expect"]);

    let source = reader.required(
        root,
        "source",
        top,
        "Write the vendor docs page this was shaped from, or \"assumed\".",
    );
    if let Some(source) = &source
        && source != "assumed"
        && !(source.starts_with("https://") && source.len() > 12 && !source.contains(' '))
    {
        reader.invalid(
            &root["source"],
            "source is not a docs page.",
            "Write the https address of the page this was shaped from, or \"assumed\".",
        );
    }

    let mut at = Address::new("acme", "api", "production");
    if let Some(table) = root.get("address").and_then(|n| reader.table(n, "address")) {
        reader.known(table, "address", &["org", "project", "environment"]);
        for (name, part) in [
            ("org", &mut at.org),
            ("project", &mut at.project),
            ("environment", &mut at.environment),
        ] {
            if let Some(text) = table.get(name).and_then(|n| reader.string(n, name)) {
                *part = text;
            }
        }
    }

    let exchanges = match root.get("exchange") {
        Some(node) => match node.get_ref().as_array() {
            Some(items) => items.iter().filter_map(|e| exchange(reader, e)).collect(),
            None => {
                reader.invalid(node, "exchange is one table.", "Write [[exchange]].");
                Vec::new()
            }
        },
        None => {
            reader.missing(
                top,
                "[[exchange]]",
                "Add one [[exchange]] per request, with request, status and response.",
            );
            Vec::new()
        }
    };

    let fix = "Add [expect] with values = [\"KEY\"], or outcome = \"auth\".";
    let Some(node) = root.get("expect") else {
        reader.missing(top, "[expect]", fix);
        return None;
    };
    let table = reader.table(node, "expect")?;
    let expect_at = reader.at(&node.span());
    reader.known(table, "expect", &["values", "unset", "outcome"]);
    let mut list = |name: &str| {
        let node = table.get(name);
        node.map(|node| reader.strings(node, name))
    };
    let expect = match (list("values"), list("unset"), table.get("outcome")) {
        (None, None, Some(node)) => match node.get_ref().as_str().and_then(Kind::outcome) {
            Some(kind) => Expect::Outcome(kind),
            None => {
                reader.invalid(
                    node,
                    "outcome is not one penv knows.",
                    format!("Use one of: {}.", outcomes()),
                );
                return None;
            }
        },
        (None, None, None) | (_, _, Some(_)) => {
            reader.report(
                expect_at,
                "field_invalid",
                "expect wants either values and unset, or outcome.",
                fix,
            );
            return None;
        }
        (values, unset, None) => Expect::Values {
            values: values.unwrap_or_default(),
            unset: unset.unwrap_or_default(),
        },
    };
    Some(Case {
        source: source.filter(|source| source != "assumed"),
        at,
        exchanges,
        expect,
        expect_at,
        lines: BTreeMap::new(),
    })
}

/// Where each word of each `response` first stands.
fn lines(text: &str, root: &DeTable) -> BTreeMap<String, Position> {
    let mut out = BTreeMap::new();
    let exchanges = root.get("exchange").and_then(|n| n.get_ref().as_array());
    for exchange in exchanges.into_iter().flat_map(|items| items.iter()) {
        let table = exchange.get_ref().as_table();
        let Some(node) = table.and_then(|table| table.get("response")) else {
            continue;
        };
        let start = node.span().start;
        let written = text.get(node.span()).unwrap_or_default();
        let mut from = 0;
        for word in written.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if !word.is_empty() {
                let at = Position::of(text, start + from);
                out.entry(word.to_string()).or_insert(at);
            }
            // One byte for an ASCII separator, more for others.
            from += word.len();
            from += written[from..].chars().next().map_or(0, char::len_utf8);
        }
    }
    out
}

fn exchange<'a>(reader: &mut Reader<'a>, node: &Node<'a>) -> Option<Exchange> {
    let table = node.get_ref().as_table()?;
    let at = reader.at(&node.span());
    reader.known(
        table,
        "[[exchange]]",
        &["request", "headers", "body", "status", "response"],
    );
    let request = match table.get("request") {
        Some(node) => planted(reader, node, "request"),
        None => {
            reader.missing(at, "request", "Write request = \"GET /path?query=api\".");
            None
        }
    };
    let status = match table.get("status") {
        Some(node) => {
            let status = node.get_ref().as_integer();
            let status = status.and_then(|i| i.as_str().parse().ok());
            let status = status.filter(|s| (200..600).contains(s));
            if status.is_none() {
                reader.invalid(node, "status is not an HTTP status.", "Write status = 200.");
            }
            status
        }
        None => {
            reader.missing(at, "status", "Write status = 200.");
            None
        }
    };
    let headers = match table.get("headers") {
        Some(node) => {
            let mut out = Vec::new();
            for (key, node) in reader.table(node, "headers")? {
                let name = key.get_ref().to_ascii_lowercase();
                let at = reader.at(&key.span());
                out.push((name.clone(), planted(reader, node, &name)?, at));
            }
            Some(out)
        }
        None => None,
    };
    let body = match table.get("body") {
        Some(node) => Some(planted(reader, node, "body")?),
        None => None,
    };
    let response = match table.get("response") {
        Some(node) if node.get_ref().as_str() != Some("") => planted(reader, node, "response")?,
        _ => Template::from(Vec::new()),
    };
    Some(Exchange {
        at,
        request: request?,
        headers,
        body,
        status: status?,
        response,
    })
}

fn planted(reader: &mut Reader, node: &Node, what: &str) -> Option<Template> {
    let template = reader.template(node, what)?;
    for part in template.parts() {
        if let Part::Name(name) = part
            && Planted::parse(name).is_none()
        {
            let quoted = reader.text.get(node.span().start..).unwrap_or_default();
            let offset = node.span().start + quoted.find(name.as_str()).unwrap_or_default();
            let at = Position::of(reader.text, offset);
            reader.report(
                at,
                "unknown_name",
                format!("{what} has a placeholder a case does not know."),
                "Write {{ fake.KEY }}, {{ decoy.KEY }}, or {{ fake.KEY | json }} inside JSON inside a string.",
            );
        }
    }
    Some(template)
}
