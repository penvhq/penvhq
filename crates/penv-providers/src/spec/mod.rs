use std::collections::{BTreeMap, BTreeSet};

use serde_json::Number;

use crate::diagnostic::{Diagnostic, Position};
use crate::pointer::{Pointer, PointerTemplate};
use crate::provider::Kind;
use crate::template::{Part, Template};

mod body;
mod load;
mod rules;
mod step;

pub use body::{Body, has};
pub use load::{is_label, outcomes, plain_url};

pub const FILE: &str = "provider.toml";
pub const ADDRESS: [&str; 3] = ["org", "project", "environment"];

/// One `provider.toml`, checked. Everything the engine needs, and no behaviour.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The folder's name, which is the word in `@penv=`.
    pub folder: String,
    pub title: String,
    /// `None`: the file's `Read` starts a program.
    pub url: Option<Template>,
    pub headers: Vec<(String, Template)>,
    /// The service the AWS signer signs for.
    pub sign: Option<String>,
    pub credentials: Vec<Var>,
    pub settings: Vec<Var>,
    /// Steps written without `[[Store]]` are one unnamed store of secrets.
    pub stores: Vec<Store>,
    pub error_code: Option<Pointer>,
    /// By the vendor's error code, or a program's exit code.
    pub errors: BTreeMap<String, Kind>,
    /// Of the file's text, so a changed definition is another provider.
    pub digest: String,
    marks: BTreeMap<String, Position>,
}

/// A value penv takes from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub env: String,
    pub optional: bool,
    pub default: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreType {
    Secrets,
    Variables,
}

impl StoreType {
    pub fn word(self) -> &'static str {
        match self {
            StoreType::Secrets => "secrets",
            StoreType::Variables => "variables",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    pub name: Option<String>,
    pub kind: StoreType,
    /// The first store that lists the same place. Equal numbers are one place.
    pub place: usize,
    pub reads: Vec<Read>,
    pub writes: Vec<Write>,
    pub unsets: Vec<Step>,
}

/// One request or program, whichever block it stands in.
#[derive(Debug, Clone)]
pub struct Step {
    /// `Read.0`, or `Store.1.Write.0`.
    pub field: String,
    pub call: Call,
    pub headers: Vec<(String, Template)>,
    pub capture: Vec<(String, Pointer)>,
    pub keep_if: Option<Keep>,
    /// `None`: the step is not a list.
    pub next: Option<NextPage>,
    pub fail_if_found: Vec<Pointer>,
    pub runs: Runs,
}

#[derive(Debug, Clone)]
pub enum Call {
    Http(Http),
    /// The program's name, then its arguments.
    Program(Vec<Template>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Http {
    pub method: &'static str,
    pub path: Template,
    /// Each `key=value`.
    pub query: Vec<Template>,
    pub body: Option<Body>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    Once,
    PerVariable,
    /// One request: a part of its body repeats for each variable.
    Repeats,
}

#[derive(Debug, Clone, PartialEq)]
pub enum NextPage {
    None,
    /// The next page's token, which `{{ next_page }}` sends.
    Token(Pointer),
    /// The next page's whole address.
    Url(Pointer),
    Numbered,
}

impl NextPage {
    pub fn word(&self) -> &'static str {
        match self {
            NextPage::None => "none",
            NextPage::Token(_) => "token",
            NextPage::Url(_) => "url",
            NextPage::Numbered => "numbered",
        }
    }
}

/// Every pointer must hold its value.
pub type Table = Vec<(Pointer, Want)>;

#[derive(Debug, Clone, PartialEq)]
pub enum Want {
    Text(Template),
    Number(Number),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Keep {
    /// The first is this place's own entry, the later ones are shared.
    pub tables: Vec<Table>,
    /// Written as a list.
    pub ranked: bool,
}

impl Keep {
    /// A name it drops is free here: the entry belongs to another address.
    pub fn names_the_address(&self) -> bool {
        let mut wants = wants(&self.tables);
        wants.any(|text| ADDRESS.iter().any(|part| text.uses(part)))
    }
}

#[derive(Debug, Clone)]
pub struct Read {
    pub step: Step,
    pub variables_at: Option<PointerTemplate>,
    pub name_at: Option<Pointer>,
    pub value_at: Option<ValueAt>,
    pub base64: bool,
    /// Any one that holds withholds the value.
    pub withheld_if: Vec<Table>,
    pub name_match: Option<NameMatch>,
    pub json_in: Option<Template>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ValueAt {
    At(Pointer),
    /// The vendor never gives a value back.
    Withheld,
}

/// What stands before `{{ name }}`, cut at each `*`.
#[derive(Debug, Clone, PartialEq)]
pub struct NameMatch {
    pub whole: Template,
    pub before: Vec<Template>,
}

#[derive(Debug, Clone)]
pub struct Write {
    pub step: Step,
    pub only_if: Option<OnlyIf>,
    /// `EncryptWith = "sealed-box"`: to `{{ public_key }}`.
    pub sealed: bool,
    pub refuse: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnlyIf {
    VariableMissing,
    VariableExists,
    DocumentMissing,
    DocumentExists,
}

impl Spec {
    /// Every problem at once, each with its line.
    pub fn parse(folder: &str, text: &str) -> Result<Spec, Vec<Diagnostic>> {
        load::load(folder, text)
    }

    /// Where a field is written; a field that is absent is at its table.
    pub fn position(&self, field: &str) -> Position {
        let mut field = field;
        loop {
            if let Some(at) = self.marks.get(field) {
                return *at;
            }
            match field.rfind('.') {
                Some(dot) => field = &field[..dot],
                None => return Position::START,
            }
        }
    }

    /// The products of the file, in its order. `None` is the folder name alone.
    pub fn names(&self) -> Vec<Option<&str>> {
        let mut out = Vec::new();
        for store in &self.stores {
            let name = store.name.as_deref();
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// The stores one `@penv=` word answers for, with their place in the file.
    pub fn stores_of(&self, name: Option<&str>) -> impl Iterator<Item = (usize, &Store)> {
        let stores = self.stores.iter().enumerate();
        stores.filter(move |(_, store)| store.name.as_deref() == name)
    }

    /// The word before the colon in `@penv=`.
    pub fn provider(&self, name: Option<&str>) -> String {
        match name {
            Some(name) => format!("{}.{name}", self.folder),
            None => self.folder.clone(),
        }
    }

    /// Whether the stores under `name` use a part of the address.
    pub fn uses(&self, name: Option<&str>, part: &str) -> bool {
        let headers = self.headers.iter().any(|(_, value)| value.uses(part));
        headers
            || self
                .stores_of(name)
                .any(|(_, store)| store.strings().iter().any(|(_, text)| text.uses(part)))
    }

    pub fn vars(&self) -> impl Iterator<Item = &Var> {
        self.credentials.iter().chain(&self.settings)
    }

    pub fn url_setting(&self) -> Option<&str> {
        match self.url.as_ref()?.parts() {
            [Part::Name(name)] => Some(name),
            _ => None,
        }
    }
}

impl Store {
    pub fn steps(&self) -> impl Iterator<Item = &Step> {
        let reads = self.reads.iter().map(|read| &read.step);
        let writes = self.writes.iter().map(|write| &write.step);
        reads.chain(writes).chain(&self.unsets)
    }

    /// The `Read` that lists the variables.
    pub fn list(&self) -> Option<&Read> {
        self.reads.iter().find(|read| read.variables_at.is_some())
    }

    /// Whether its writes send one document, not one value each.
    pub fn is_document(&self) -> bool {
        let mut captures = self.writes.iter().flat_map(|write| &write.step.capture);
        captures.any(|(name, _)| name == "document")
    }

    /// What its Reads capture once, for all its variables.
    pub fn once(&self) -> impl Iterator<Item = &str> {
        let once = |read: &&Read| read.variables_at.is_none() && read.step.runs == Runs::Once;
        let captures = self.reads.iter().filter(once);
        captures.flat_map(|read| read.step.capture.iter().map(|(name, _)| name.as_str()))
    }

    /// `name`, and the captures that belong to each variable.
    pub fn each(&self) -> BTreeSet<String> {
        let listed =
            |read: &&Read| read.variables_at.is_some() || read.step.runs == Runs::PerVariable;
        let captures = self.reads.iter().filter(listed);
        let captures = captures.flat_map(|read| &read.step.capture);
        captures
            .map(|(name, _)| name.clone())
            .chain(["name".to_string()])
            .collect()
    }

    /// The vendor keeps its values in base64.
    pub fn is_base64(&self) -> bool {
        self.reads.iter().any(|read| read.base64)
    }

    /// The vendor never gives a value of this store back.
    pub fn is_write_only(&self) -> bool {
        let mut reads = self.reads.iter();
        reads.any(|read| read.value_at == Some(ValueAt::Withheld))
    }

    /// Every string a placeholder can stand in, with its field. A path is cut
    /// at its slashes: a part of the address stays inside one of the pieces.
    pub fn strings(&self) -> Vec<(String, Template)> {
        let mut out = Vec::new();
        for read in &self.reads {
            out.extend(read.strings());
        }
        for step in self.writes.iter().map(|w| &w.step).chain(&self.unsets) {
            out.extend(step.strings());
        }
        out
    }
}

impl Read {
    pub fn strings(&self) -> Vec<(String, Template)> {
        let mut out = self.step.strings();
        let field = |word: &str| format!("{}.{word}", self.step.field);
        let parts = self.variables_at.iter().flat_map(PointerTemplate::parts);
        out.extend(parts.map(|part| (field("VariablesAt"), part.clone())));
        out.extend(
            self.name_match
                .iter()
                .map(|m| (field("NameMatch"), m.whole.clone())),
        );
        out.extend(
            self.json_in
                .iter()
                .map(|t| (field("JsonVariablesIn"), t.clone())),
        );
        out.extend(wants(&self.withheld_if).map(|t| (field("ValueWithheldIf"), t.clone())));
        out
    }

    pub fn value_pointer(&self) -> Option<&Pointer> {
        match &self.value_at {
            Some(ValueAt::At(pointer)) => Some(pointer),
            _ => None,
        }
    }

    /// A `Read` that gives nothing, and fails when the vendor has more than the list.
    pub fn is_check(&self) -> bool {
        self.variables_at.is_none() && self.value_at.is_none() && self.step.capture.is_empty()
    }
}

impl Step {
    pub fn strings(&self) -> Vec<(String, Template)> {
        let field = |word: &str| format!("{}.{word}", self.field);
        let mut out = Vec::new();
        match &self.call {
            Call::Http(http) => {
                let request = http.path.split('/').into_iter().chain(http.query.clone());
                out.extend(request.map(|text| (field("Request"), text)));
                let body = http.body.iter().flat_map(Body::templates);
                out.extend(body.map(|text| (field("Body"), text.clone())));
            }
            Call::Program(words) => {
                out.extend(words.iter().map(|text| (field("Run"), text.clone())));
            }
        }
        out.extend(
            self.headers
                .iter()
                .map(|(_, text)| (field("Headers"), text.clone())),
        );
        let keep = self.keep_if.iter().flat_map(|keep| wants(&keep.tables));
        out.extend(keep.map(|text| (field("KeepIf"), text.clone())));
        out
    }

    /// Whether its method only looks something up.
    pub fn looks_up(&self) -> bool {
        matches!(&self.call, Call::Http(http) if http.method == "GET")
    }

    pub fn body(&self) -> Option<&Body> {
        match &self.call {
            Call::Http(http) => http.body.as_ref(),
            Call::Program(_) => None,
        }
    }

    pub fn deletes(&self) -> bool {
        matches!(&self.call, Call::Http(http) if http.method == "DELETE")
    }

    pub fn posts(&self) -> bool {
        matches!(&self.call, Call::Http(http) if http.method == "POST")
    }

    /// Whether its request holds this placeholder, in a header too.
    pub fn sends(&self, name: &str) -> bool {
        self.asks_with(&BTreeSet::from([name.to_string()]))
            || self.headers.iter().any(|(_, text)| text.uses(name))
    }

    /// Whether its `Request` or `Body` holds one of these placeholders.
    pub fn asks_with(&self, names: &BTreeSet<String>) -> bool {
        let Call::Http(http) = &self.call else {
            return false;
        };
        let body = http.body.iter().flat_map(Body::templates);
        [&http.path]
            .into_iter()
            .chain(&http.query)
            .chain(body)
            .any(|text| text.slots().any(|slot| names.contains(slot.name)))
    }
}

impl Http {
    /// The request as the file has it.
    pub fn source(&self) -> String {
        let query: Vec<_> = self.query.iter().map(Template::source).collect();
        let mark = if query.is_empty() { "" } else { "?" };
        format!(
            "{} {}{mark}{}",
            self.method,
            self.path.source(),
            query.join("&")
        )
    }
}

fn wants(tables: &[Table]) -> impl Iterator<Item = &Template> {
    tables.iter().flatten().filter_map(|(_, want)| match want {
        Want::Text(text) => Some(text),
        _ => None,
    })
}
