use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::Address;
use toml::de::DeTable;

use crate::conformance::write::{self, Wanted};
use crate::diagnostic::{Diagnostic, Position};
use crate::provider::Kind;
use crate::reader::{Node, Reader};
use crate::spec::outcomes;
use crate::template::{Part, Template};

mod program;

pub use program::Started;

/// One recorded conversation with the vendor, and what penv must make of it.
pub struct Case {
    /// `None`: assumed, with no vendor page behind it.
    pub source: Option<String>,
    /// The `Name` of the stores it speaks to.
    pub name: Option<String>,
    org: Option<String>,
    project: String,
    environment: String,
    pub exchanges: Vec<Exchange>,
    /// The exchanges that start a program, which has no other kind.
    pub started: Vec<Started>,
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
    Values(Values),
    Outcome(Kind),
    /// A case that writes.
    Written(Wanted),
}

/// What a read must come back with, by key.
#[derive(Default)]
pub struct Values {
    pub values: Vec<String>,
    /// Listed with no value.
    pub unset: Vec<String>,
    /// Listed, and never given to penv.
    pub withheld: Vec<String>,
    pub skipped: Vec<String>,
}

impl Values {
    pub fn names(&self, key: &String) -> bool {
        [&self.values, &self.unset, &self.withheld]
            .iter()
            .any(|list| list.contains(key))
    }
}

/// What a placeholder in a case stands for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Planted {
    Fake(String),
    Decoy(String),
}

/// How a case writes a value, as the vendor would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Text,
    /// Inside JSON that is itself a JSON string.
    Json,
    Base64,
    /// The keys and values as one JSON object, in base64.
    ObjectBase64,
    /// Encrypted to `{{ fake.public_key }}`.
    Sealed,
}

impl Planted {
    /// `fake.KEY` or `decoy.KEY`, and what is done to it. Only an object has several.
    pub fn parse(text: &str) -> Option<(Vec<Planted>, Form)> {
        let mut words = text.split('|').map(str::trim);
        let names: Vec<_> = words.next()?.split(',').map(Planted::one).collect();
        let names = names.into_iter().collect::<Option<Vec<_>>>()?;
        let form = match words.collect::<Vec<_>>().as_slice() {
            [] => Form::Text,
            ["json"] => Form::Json,
            ["base64"] => Form::Base64,
            ["object", "base64"] => Form::ObjectBase64,
            ["sealed"] => Form::Sealed,
            _ => return None,
        };
        (names.len() == 1 || form == Form::ObjectBase64).then_some((names, form))
    }

    fn one(text: &str) -> Option<Planted> {
        let (kind, key) = text.trim().split_once('.')?;
        let good = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        match kind {
            "fake" if good => Some(Planted::Fake(key.into())),
            "decoy" if good => Some(Planted::Decoy(key.into())),
            _ => None,
        }
    }

    pub fn key(&self) -> &str {
        match self {
            Planted::Fake(key) | Planted::Decoy(key) => key,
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

    /// The address it reads. An org nobody wrote is there only if the provider has one.
    pub fn address(&self, has_org: bool) -> Address {
        let org = self.org.as_deref();
        let org = org.unwrap_or(if has_org { "acme" } else { "" });
        Address::new(org, &self.project, &self.environment)
    }

    /// Every fake a response holds, once.
    pub fn answered(&self) -> BTreeSet<String> {
        let responses = self.exchanges.iter().map(|e| &e.response);
        let responses = responses.chain(self.started.iter().map(|s| &s.response));
        let names = responses.flat_map(Template::names);
        let planted = names.filter_map(|name| Some(Planted::parse(name)?.0));
        let fakes = planted.flatten().filter_map(|planted| match planted {
            Planted::Fake(key) => Some(key),
            Planted::Decoy(_) => None,
        });
        fakes.collect()
    }

    pub fn planted(&self) -> Vec<Planted> {
        let templates = self.exchanges.iter().flat_map(|exchange| {
            let headers = exchange.headers.iter().flatten().map(|(_, value, _)| value);
            [&exchange.request, &exchange.response]
                .into_iter()
                .chain(headers)
                .chain(&exchange.body)
        });
        let started = self.started.iter().flat_map(Started::templates);
        templates
            .chain(started)
            .flat_map(Template::names)
            .filter_map(|name| Some(Planted::parse(name)?.0))
            .flatten()
            .chain(match &self.expect {
                Expect::Written(wanted) => wanted.planted(),
                _ => Vec::new(),
            })
            .collect()
    }
}

fn case<'a>(reader: &mut Reader<'a>, root: &DeTable<'a>) -> Option<Case> {
    let top = Position::START;
    let mut known = vec!["Source", "Name", "Address", "Exchange", "Expect"];
    known.extend(write::FIELDS);
    reader.known(root, "a case", &known);

    let source = reader.required(
        root,
        "Source",
        top,
        "Write the vendor docs page this was shaped from, or \"assumed\".",
    );
    if let Some(source) = &source
        && source != "assumed"
        && !(source.starts_with("https://") && source.len() > 12 && !source.contains(' '))
    {
        reader.invalid(
            &root["Source"],
            "Source is not a docs page.",
            "Write the https address of the page this was shaped from, or \"assumed\".",
        );
    }

    let name = root.get("Name").and_then(|n| reader.string(n, "Name"));
    let mut org = None;
    let (mut project, mut environment) = ("api".to_string(), "production".to_string());
    if let Some(table) = root.get("Address").and_then(|n| reader.table(n, "Address")) {
        reader.known(table, "Address", &["Org", "Project", "Environment"]);
        let mut text = |name: &str| table.get(name).and_then(|n| reader.string(n, name));
        org = text("Org");
        project = text("Project").unwrap_or(project);
        environment = text("Environment").unwrap_or(environment);
    }

    let started = program::started(reader, root);
    let exchanges = match root.get("Exchange") {
        Some(node) => match node.get_ref().as_array() {
            Some(items) => {
                let requests = items.iter().filter(|e| !program::is_run(e));
                requests.filter_map(|e| exchange(reader, e)).collect()
            }
            None => {
                reader.invalid(node, "Exchange is one table.", "Write [[Exchange]].");
                Vec::new()
            }
        },
        // A write that is refused before it is sent has none.
        None if write::FIELDS.iter().any(|field| root.contains_key(*field)) => Vec::new(),
        None => {
            reader.missing(
                top,
                "[[Exchange]]",
                "Add one [[Exchange]] per request, with Request, Status and Response.",
            );
            Vec::new()
        }
    };

    let fix = "Add [Expect] with Values = [\"KEY\"], or Outcome = \"auth\".";
    let Some(node) = root.get("Expect") else {
        reader.missing(top, "[Expect]", fix);
        return None;
    };
    let table = reader.table(node, "Expect")?;
    let expect_at = reader.at(&node.span());
    if write::FIELDS.iter().any(|field| root.contains_key(*field)) {
        let wanted = write::parse(reader, root, table)?;
        return Some(Case {
            source: source.filter(|source| source != "assumed"),
            name,
            org,
            project,
            environment,
            exchanges,
            started,
            expect: Expect::Written(wanted),
            expect_at,
            lines: BTreeMap::new(),
        });
    }
    reader.known(
        table,
        "Expect",
        &["Values", "Unset", "Withheld", "Skipped", "Outcome"],
    );
    let mut list = |name: &str| {
        let node = table.get(name);
        node.map(|node| reader.strings(node, name))
    };
    let outcome = table.get("Outcome");
    let lists = ["Values", "Unset", "Withheld", "Skipped"].map(&mut list);
    let expect = match (lists.iter().any(Option::is_some), outcome) {
        (false, Some(node)) => match node.get_ref().as_str().and_then(Kind::outcome) {
            Some(kind) => Expect::Outcome(kind),
            None => {
                reader.invalid(
                    node,
                    "Outcome is not one penv knows.",
                    format!("Use one of: {}.", outcomes(&Kind::OUTCOMES)),
                );
                return None;
            }
        },
        (true, None) => {
            let [values, unset, withheld, skipped] = lists.map(Option::unwrap_or_default);
            Expect::Values(Values {
                values,
                unset,
                withheld,
                skipped,
            })
        }
        _ => {
            reader.report(
                expect_at,
                "field_invalid",
                "Expect wants either Values, Unset, Withheld and Skipped, or Outcome.",
                fix,
            );
            return None;
        }
    };
    Some(Case {
        source: source.filter(|source| source != "assumed"),
        name,
        org,
        project,
        environment,
        exchanges,
        started,
        expect,
        expect_at,
        lines: BTreeMap::new(),
    })
}

/// Where each word of each `response` first stands.
fn lines(text: &str, root: &DeTable) -> BTreeMap<String, Position> {
    let mut out = BTreeMap::new();
    let exchanges = root.get("Exchange").and_then(|n| n.get_ref().as_array());
    for exchange in exchanges.into_iter().flat_map(|items| items.iter()) {
        let table = exchange.get_ref().as_table();
        let Some(node) = table.and_then(|table| table.get("Response")) else {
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
        "[[Exchange]]",
        &["Request", "Headers", "Body", "Status", "Response"],
    );
    let request = match table.get("Request") {
        Some(node) => planted(reader, node, "Request"),
        None => {
            reader.missing(at, "Request", "Write Request = \"GET /path?query=api\".");
            None
        }
    };
    let status = match table.get("Status") {
        Some(node) => {
            let status = node.get_ref().as_integer();
            let status = status.and_then(|i| i.as_str().parse().ok());
            let status = status.filter(|s| (200..600).contains(s));
            if status.is_none() {
                reader.invalid(node, "Status is not an HTTP status.", "Write Status = 200.");
            }
            status
        }
        None => {
            reader.missing(at, "Status", "Write Status = 200.");
            None
        }
    };
    let headers = match table.get("Headers") {
        Some(node) => {
            let mut out = Vec::new();
            for (key, node) in reader.table(node, "Headers")? {
                let name = key.get_ref().to_ascii_lowercase();
                let at = reader.at(&key.span());
                if out.iter().any(|(n, _, _)| *n == name) {
                    reader.report(
                        at,
                        "field_invalid",
                        format!("{name} is written twice."),
                        "Keep one.",
                    );
                }
                out.push((name.clone(), planted(reader, node, &name)?, at));
            }
            Some(out)
        }
        None => None,
    };
    let body = match table.get("Body") {
        Some(node) => Some(planted(reader, node, "Body")?),
        None => None,
    };
    let response = match table.get("Response") {
        Some(node) if node.get_ref().as_str() != Some("") => planted(reader, node, "Response")?,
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
                format!("{{{{ {name} }}}} is not a placeholder a case knows."),
                "Write {{ fake.KEY }} or {{ decoy.KEY }}, with | json inside JSON inside a string, or | base64 or | sealed where the vendor encodes it.",
            );
        }
    }
    Some(template)
}
