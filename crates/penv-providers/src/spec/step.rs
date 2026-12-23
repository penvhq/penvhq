//! `[[Read]]`, `[[Write]]` and `[[Unset]]`, field by field.

use std::collections::BTreeSet;

use serde_json::{Number, Value};
use toml::de::{DeTable, DeValue};

use super::load::{Loader, is_name};
use super::{
    Body, Call, Http, Keep, NameMatch, NextPage, OnlyIf, Read, Runs, Step, Table, ValueAt, Want,
    Write,
};
use crate::diagnostic::Position;
use crate::pointer::{Pointer, PointerTemplate};
use crate::reader::Node;
use crate::template::{Part, Template};

pub const READ: &[&str] = &[
    "Request",
    "Run",
    "Headers",
    "Body",
    "NextPage",
    "Capture",
    "VariablesAt",
    "NameAt",
    "ValueAt",
    "NameMatch",
    "JsonVariablesIn",
    "DecodeValue",
    "KeepIf",
    "ValueWithheldIf",
    "FailIfFound",
];
pub const WRITE: &[&str] = &[
    "OnlyIf",
    "Request",
    "Headers",
    "Body",
    "NextPage",
    "Capture",
    "KeepIf",
    "FailIfFound",
    "EncryptWith",
    "RefuseValuesWith",
];
pub const UNSET: &[&str] = &[
    "Request",
    "Headers",
    "Body",
    "NextPage",
    "Capture",
    "KeepIf",
    "FailIfFound",
];

/// Known only once a step of the write captures them, and to that write alone.
pub const OF_A_WRITE: [&str; 3] = ["document", "version", "public_key"];
const PAGING: &str = "Write NextPage = \"none\" when the docs show one answer with everything, \"/pointer\" to the next page's token or address, or \"numbered\".";
const PAGE: &str = "next_page";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Read,
    Write,
    Unset,
}

impl Block {
    pub fn word(self) -> &'static str {
        match self {
            Block::Read => "Read",
            Block::Write => "Write",
            Block::Unset => "Unset",
        }
    }

    fn methods(self) -> &'static [&'static str] {
        match self {
            Block::Read => &["GET", "POST"],
            _ => &["GET", "POST", "PUT", "PATCH", "DELETE"],
        }
    }
}

/// `name`, and the captures that belong to each variable.
pub type Each = BTreeSet<String>;

impl<'a> Loader<'a> {
    pub fn read(
        &mut self,
        table: &DeTable<'a>,
        at: Position,
        field: String,
        each: &Each,
        listed: bool,
    ) -> Option<Read> {
        let variables_at = table.get("VariablesAt").and_then(|node| {
            let text = self.reader.string(node, "VariablesAt")?;
            match PointerTemplate::parse(&text) {
                Ok(pointer) => {
                    if !pointer.ends_in_star() {
                        self.reader.invalid(
                            node,
                            "VariablesAt names one place, not every entry in it.",
                            "End it in /*, as in /secrets/*.",
                        );
                    }
                    Some(pointer)
                }
                Err(why) => {
                    self.reader.invalid(
                        node,
                        format!("VariablesAt: {why}."),
                        "Write a pointer such as /secrets/*.",
                    );
                    None
                }
            }
        });
        let listing = table.contains_key("VariablesAt");
        let step = self.step(table, at, field, Block::Read, each, listing)?;
        let per_variable = step.runs == Runs::PerVariable;

        if per_variable && !listed {
            self.reader.report(
                at,
                "field_invalid",
                "This Read asks once per variable, and no Read before it lists them.",
                "Add a [[Read]] with VariablesAt before it.",
            );
        }
        if step.runs == Runs::Repeats {
            self.reader.invalid(
                &table["Body"],
                "One Read cannot ask for many variables at once.",
                "Put the placeholder in Request: penv then asks for each one.",
            );
        }
        for word in ["NameAt", "NameMatch", "JsonVariablesIn"] {
            if let Some(node) = table.get(word).filter(|_| !listing) {
                self.reader.invalid(
                    node,
                    format!("{word} needs VariablesAt beside it."),
                    "Put it on the Read that lists the variables.",
                );
            }
        }
        for word in ["ValueAt", "DecodeValue", "ValueWithheldIf"] {
            if let Some(node) = table.get(word).filter(|_| !listing && !per_variable) {
                self.reader.invalid(
                    node,
                    format!("{word} is on a Read that gives no variable."),
                    "Put it on the Read that lists the variables, or that asks for each.",
                );
            }
        }
        let gives = ["VariablesAt", "ValueAt", "Capture", "JsonVariablesIn"];
        if !gives.iter().any(|word| table.contains_key(*word)) {
            if !table.contains_key("FailIfFound") {
                self.reader.report(
                    at,
                    "field_missing",
                    "This Read gives nothing and checks nothing.",
                    "Add VariablesAt = \"/pointer/*\" to list the variables, Capture to find an id, or FailIfFound to check.",
                );
            } else if let Some((_, node)) = table
                .iter()
                .find(|(key, _)| !["Request", "FailIfFound"].contains(&key.get_ref().as_ref()))
            {
                self.reader.invalid(
                    node,
                    "A Read that only checks holds Request and FailIfFound, and nothing else.",
                    "Remove this, or say what the Read gives.",
                );
            }
        }

        let value_at = table.get("ValueAt").and_then(|node| {
            if node.get_ref().as_str() == Some("withheld") {
                if per_variable {
                    self.reader.invalid(
                        node,
                        "A withheld value is never asked for.",
                        "Write it on the Read that lists the variables, and remove this one.",
                    );
                }
                return Some(ValueAt::Withheld);
            }
            if node.get_ref().as_str().is_some_and(|t| !t.starts_with('/')) {
                self.reader.invalid(
                    node,
                    "ValueAt is not a pointer or \"withheld\".",
                    "Write \"/value\", or \"withheld\" when the vendor never gives a value back.",
                );
                return None;
            }
            self.pointer(table, "ValueAt", false).map(ValueAt::At)
        });
        let base64 = match table.get("DecodeValue").map(|n| (n, n.get_ref().as_str())) {
            None => false,
            Some((_, Some("base64"))) => true,
            Some((node, _)) => {
                self.reader.invalid(
                    node,
                    "DecodeValue is not an encoding penv has.",
                    "Write DecodeValue = \"base64\", the only one.",
                );
                false
            }
        };
        if value_at == Some(ValueAt::Withheld) {
            for word in ["DecodeValue", "JsonVariablesIn", "ValueWithheldIf"] {
                if let Some(node) = table.get(word) {
                    self.reader.invalid(
                        node,
                        format!("ValueAt is \"withheld\", so {word} has no value to look at."),
                        "Remove one of the two.",
                    );
                }
            }
        }
        let withheld_if = match table.get("ValueWithheldIf") {
            Some(node) => self.conditions(node, "ValueWithheldIf").tables,
            None => Vec::new(),
        };
        let name_match = table
            .get("NameMatch")
            .and_then(|node| self.name_match(node));
        let json_in = table
            .get("JsonVariablesIn")
            .and_then(|node| self.reader.template(node, "JsonVariablesIn"));
        Some(Read {
            variables_at,
            name_at: self.pointer(table, "NameAt", false),
            value_at,
            base64,
            withheld_if,
            name_match,
            json_in,
            step,
        })
    }

    pub fn write(
        &mut self,
        table: &DeTable<'a>,
        at: Position,
        field: String,
        each: &Each,
    ) -> Option<Write> {
        let step = self.step(table, at, field, Block::Write, each, false)?;
        let only_if = table.get("OnlyIf").and_then(|node| {
            let only_if = match node.get_ref().as_str() {
                Some("variable_missing") => Some(OnlyIf::VariableMissing),
                Some("variable_exists") => Some(OnlyIf::VariableExists),
                Some("document_missing") => Some(OnlyIf::DocumentMissing),
                Some("document_exists") => Some(OnlyIf::DocumentExists),
                _ => None,
            };
            if only_if.is_none() {
                self.reader.invalid(
                    node,
                    "OnlyIf is not a condition penv has.",
                    "Use one of: variable_missing, variable_exists, document_missing, document_exists.",
                );
            }
            only_if
        });
        let sealed = match table.get("EncryptWith").map(|n| (n, n.get_ref().as_str())) {
            None => false,
            Some((_, Some("sealed-box"))) => true,
            Some((node, _)) => {
                self.reader.invalid(
                    node,
                    "EncryptWith is not a method penv has.",
                    "Write EncryptWith = \"sealed-box\", the only one.",
                );
                false
            }
        };
        let refuse = table
            .get("RefuseValuesWith")
            .and_then(|node| self.reader.string(node, "RefuseValuesWith"));
        Some(Write {
            step,
            only_if,
            sealed,
            refuse,
        })
    }

    pub fn step(
        &mut self,
        table: &DeTable<'a>,
        at: Position,
        field: String,
        block: Block,
        each: &Each,
        listing: bool,
    ) -> Option<Step> {
        let call = self.call(table, at, block);
        let headers = match table.get("Headers") {
            Some(node) => {
                let signed = self.signed;
                self.headers(node, signed, &format!("{field}.Headers."))
            }
            None => Vec::new(),
        };
        let capture = match table.get("Capture") {
            Some(node) => self.captures(node, block, listing),
            None => Vec::new(),
        };
        let keep_if = table.get("KeepIf").map(|node| {
            let keep = self.conditions(node, "KeepIf");
            if !listing && !capture.iter().any(|(_, pointer)| pointer.has_star()) {
                self.reader.invalid(
                    node,
                    "KeepIf has no list to choose from.",
                    "Put it beside VariablesAt, or beside a Capture with a * in it.",
                );
            }
            keep
        });
        let fail_if_found = self.fail_if_found(table);
        let call = call?;
        let runs = self.runs(table, &call, each);
        let paged = listing || capture.iter().any(|(_, pointer)| pointer.has_star());
        let next = match &call {
            Call::Http(http) => {
                let list = paged && runs != Runs::PerVariable;
                self.next_page(table, at, http, list)
            }
            Call::Program(_) => None,
        };
        Some(Step {
            field,
            call,
            headers,
            capture,
            keep_if,
            next,
            fail_if_found,
            runs,
        })
    }

    fn call(&mut self, table: &DeTable<'a>, at: Position, block: Block) -> Option<Call> {
        if let Some(node) = table.get("Run") {
            if block != Block::Read {
                self.reader.report(
                    self.reader.at(&node.span()),
                    "run_cannot_write",
                    format!("A program may not {}.", block.word().to_lowercase()),
                    "A value would stand in its arguments, which other programs can see. Use Request.",
                );
                return None;
            }
            return self.program(table, node);
        }
        let Some(node) = table.get("Request") else {
            self.reader
                .missing(at, "Request", "Write Request = \"GET /path\".");
            return None;
        };
        let request = self.reader.template(node, "Request")?;
        let Some((method, target)) = split_method(&request, block.methods()) else {
            let methods = block.methods().join(", ");
            self.reader.invalid(
                node,
                format!(
                    "Request is not a method and a path. {} takes {methods}.",
                    block.word()
                ),
                "Write \"GET /v1/path?query={{ project }}\". The host is Url's.",
            );
            return None;
        };
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, query.split('&')),
            None => (target, Vec::new()),
        };
        let body = match table.get("Body") {
            Some(node) => Some(self.body(node)?),
            None => None,
        };
        Some(Call::Http(Http {
            method,
            path,
            query,
            body,
        }))
    }

    fn program(&mut self, table: &DeTable<'a>, node: &Node<'a>) -> Option<Call> {
        for word in ["Request", "Headers", "Body", "NextPage", "Capture"] {
            if let Some(node) = table.get(word) {
                self.reader.invalid(
                    node,
                    format!("A Read with Run does not take {word}."),
                    "A program is started once, and its output is the whole answer. Remove this.",
                );
            }
        }
        let words = self.reader.strings(node, "Run");
        let words: Vec<_> = words.iter().map(|word| Template::parse(word)).collect();
        let words: Vec<_> = match words.into_iter().collect() {
            Ok(words) => words,
            Err(why) => {
                self.reader.invalid(
                    node,
                    format!("Run: {why}."),
                    "Write {{ name }}, with nothing but a name inside.",
                );
                return None;
            }
        };
        let good = matches!(
            words.first().map(Template::parts),
            Some([Part::Text(name)]) if !name.contains(['/', '\\']) && !name.starts_with(['-', '.'])
        );
        if !good {
            self.reader.invalid(
                node,
                "Run does not start with the name of a program.",
                "Write [\"op\", \"item\", \"get\", \"{{ project }}\"]: a name, never a path.",
            );
            return None;
        }
        Some(Call::Program(words))
    }

    /// How often the step runs, from where the variable stands in it.
    fn runs(&mut self, table: &DeTable<'a>, call: &Call, each: &Each) -> Runs {
        let Call::Http(http) = call else {
            return Runs::Once;
        };
        let value = Each::from(["value".to_string()]);
        let uses = |text: &Template| text.slots().any(|slot| each.contains(slot.name));
        if uses(&http.path) || http.query.iter().any(uses) {
            return Runs::PerVariable;
        }
        let Some(body) = &http.body else {
            return Runs::Once;
        };
        if !body.holds(each) {
            if body.holds(&value) {
                self.reader.invalid(
                    &table["Body"],
                    "Body sends a value, and nothing in the step says of which variable.",
                    "Put {{ name }} in Request or Body.",
                );
            }
            return Runs::Once;
        }
        if !body.repeats(each) {
            return Runs::PerVariable;
        }
        let mut both = each.clone();
        both.extend(value);
        if body.outside(each, &both) {
            self.reader.invalid(
                &table["Body"],
                "A part of Body repeats for each variable, and another part names one of them.",
                "Keep {{ name }}, its captures and {{ value }} inside the part that repeats.",
            );
        }
        Runs::Repeats
    }

    fn next_page(
        &mut self,
        table: &DeTable<'a>,
        at: Position,
        http: &Http,
        list: bool,
    ) -> Option<NextPage> {
        let Some(node) = table.get("NextPage") else {
            if list {
                self.reader.missing(at, "NextPage", PAGING);
            }
            self.page_slots(table, http, 0, false);
            return None;
        };
        if !list {
            self.reader.invalid(
                node,
                "NextPage is on a step that is not a list.",
                "Remove it: only a VariablesAt, or a Capture with a *, has pages.",
            );
            return None;
        }
        let sends = self.page_slots(table, http, 1, true);
        match node.get_ref().as_str() {
            Some("none") => {
                if sends > 0 {
                    self.reader.invalid(
                        node,
                        "NextPage is \"none\", and the step sends {{ next_page }}.",
                        PAGING,
                    );
                }
                Some(NextPage::None)
            }
            Some("numbered") => {
                if sends == 0 {
                    self.reader.invalid(
                        node,
                        "NextPage is \"numbered\", and the step does not send {{ next_page }}.",
                        "Add it to Request, as in &page={{ next_page }}.",
                    );
                }
                Some(NextPage::Numbered)
            }
            Some(text) if text.starts_with('/') => {
                let pointer = self.pointer(table, "NextPage", false)?;
                Some(if sends > 0 {
                    NextPage::Token(pointer)
                } else {
                    NextPage::Url(pointer)
                })
            }
            _ => {
                self.reader.invalid(
                    node,
                    "NextPage is not a pointer, \"numbered\" or \"none\".",
                    PAGING,
                );
                None
            }
        }
    }

    /// How often `{{ next_page }}` is sent. It is a whole query value or a whole
    /// member of Body, since the first request leaves it out.
    fn page_slots(&mut self, table: &DeTable<'a>, http: &Http, most: usize, list: bool) -> usize {
        let count = |text: &Template| text.slots().filter(|slot| slot.name == PAGE).count();
        let mut whole = 0;
        let mut all = count(&http.path);
        for pair in &http.query {
            all += count(pair);
            whole += usize::from(is_page(pair, true));
        }
        if let Some(body) = &http.body {
            all += body.templates().into_iter().map(count).sum::<usize>();
            whole += page_members(body);
        }
        let fix = "Write it once, as &page={{ next_page }} in Request or NextToken = \"{{ next_page }}\" in Body.";
        let node = if table.contains_key("Body")
            && http
                .body
                .as_ref()
                .is_some_and(|b| b.templates().into_iter().any(|text| text.uses(PAGE)))
        {
            &table["Body"]
        } else {
            &table["Request"]
        };
        if all > 0 && !list {
            self.reader.invalid(
                node,
                "{{ next_page }} is in a step without NextPage.",
                PAGING,
            );
        } else if all > most {
            self.reader
                .invalid(node, "{{ next_page }} is sent more than once.", fix);
        } else if all != whole {
            self.reader.invalid(
                node,
                "{{ next_page }} is not a whole query value or a whole member of Body.",
                fix,
            );
        }
        all
    }

    fn name_match(&mut self, node: &Node<'a>) -> Option<NameMatch> {
        let whole = self.reader.template(node, "NameMatch")?;
        let names = whole.slots().filter(|slot| slot.name == "name").count();
        let last = matches!(whole.parts().last(), Some(Part::Name(name)) if name == "name");
        if names != 1 || !last {
            self.reader.invalid(
                node,
                "NameMatch does not end in one {{ name }}.",
                "Write what stands before it, as in \"{{ environment }}/{{ name }}\".",
            );
            return None;
        }
        // Between slashes on both sides, in one piece of text: `*` is one whole part.
        let alone = whole.parts().iter().all(|part| match part {
            Part::Text(text) => !text.replace("/*/", "//").contains('*'),
            Part::Name(_) => true,
        });
        if !alone {
            self.reader.invalid(
                node,
                "A * in NameMatch does not stand alone between two slashes.",
                "Write projects/*/secrets/{{ name }}: it matches exactly one part.",
            );
            return None;
        }
        let parts = whole.parts()[..whole.parts().len() - 1].to_vec();
        let before = Template::from(parts).split('*');
        Some(NameMatch { whole, before })
    }

    /// `{ "/pointer" = value }`, or a list of them.
    fn conditions(&mut self, node: &Node<'a>, word: &str) -> Keep {
        let (tables, ranked) = self.reader.tables(node, word);
        let mut out = Vec::new();
        for table in tables {
            if table.is_empty() {
                self.reader.invalid(
                    node,
                    format!("{word} has a table with nothing in it."),
                    "Write { \"/pointer\" = value }.",
                );
            }
            let mut rows = Table::new();
            for (key, value) in table {
                let pointer = match Pointer::parse(key.get_ref()) {
                    Ok(pointer) if !pointer.has_star() => pointer,
                    _ => {
                        let at = self.reader.at(&key.span());
                        self.reader.report(
                            at,
                            "field_invalid",
                            format!("{word} does not name one field of the entry."),
                            "Write { \"/pointer\" = value }, with no *.",
                        );
                        continue;
                    }
                };
                let want = match value.get_ref() {
                    DeValue::Boolean(on) => Some(Want::Bool(*on)),
                    DeValue::Integer(_) | DeValue::Float(_) => match self.body(value) {
                        Some(Body::Plain(Value::Number(number))) => Some(Want::Number(number)),
                        _ => None,
                    },
                    DeValue::String(_) => self.reader.template(value, word).map(Want::Text),
                    _ => {
                        self.reader.invalid(
                            value,
                            format!("{word} compares with text, a number, true or false."),
                            "Write { \"/pointer\" = value }.",
                        );
                        None
                    }
                };
                rows.extend(want.map(|want| (pointer, want)));
            }
            out.push(rows);
        }
        Keep {
            tables: out,
            ranked,
        }
    }

    fn fail_if_found(&mut self, table: &DeTable<'a>) -> Vec<Pointer> {
        let Some(node) = table.get("FailIfFound") else {
            return Vec::new();
        };
        let Some(items) = node.get_ref().as_array() else {
            return self
                .reader
                .pointer(node, "FailIfFound")
                .into_iter()
                .collect();
        };
        if items.is_empty() {
            self.reader.invalid(
                node,
                "FailIfFound is an empty list.",
                "Write a pointer in it, or remove it.",
            );
        }
        let items = items.iter();
        items
            .filter_map(|item| self.reader.pointer(item, "FailIfFound"))
            .collect()
    }

    pub fn pointer(&mut self, table: &DeTable, field: &str, stars: bool) -> Option<Pointer> {
        let node = table.get(field)?;
        let pointer = self.reader.pointer(node, field)?;
        if pointer.has_star() && !stars {
            self.reader.invalid(
                node,
                format!("{field} points at one place and takes no *."),
                format!("Write {field} = \"/member\"."),
            );
        }
        Some(pointer)
    }

    fn captures(&mut self, node: &Node<'a>, block: Block, listing: bool) -> Vec<(String, Pointer)> {
        let Some(table) = self.reader.table(node, "Capture") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (key, node) in table {
            let name = key.get_ref().to_string();
            let kept = OF_A_WRITE.contains(&name.as_str());
            if !(is_name(&name) || kept && block == Block::Write) {
                self.reader.invalid(
                    node,
                    if kept {
                        format!(
                            "{name} is captured by a Write, never by a {}.",
                            block.word()
                        )
                    } else {
                        format!("{name} is not a name a placeholder can use.")
                    },
                    "Use lowercase letters, digits and _, and not a name penv fills.",
                );
            }
            if let Some(pointer) = self.reader.pointer(node, &name) {
                if listing && pointer.has_star() {
                    self.reader.invalid(
                        node,
                        "Capture beside VariablesAt starts at the entry and takes no *.",
                        format!("Write {name} = \"/id\"."),
                    );
                }
                out.push((name, pointer));
            }
        }
        out
    }

    pub fn body(&mut self, node: &Node<'a>) -> Option<Body> {
        Some(match node.get_ref() {
            DeValue::String(text) if text.is_empty() => Body::Plain(Value::String(String::new())),
            DeValue::String(_) => Body::Text(self.reader.template(node, "Body")?),
            DeValue::Boolean(b) => Body::Plain(Value::Bool(*b)),
            DeValue::Integer(i) => {
                let number = i64::from_str_radix(i.as_str(), i.radix()).ok();
                Body::Plain(Value::Number(self.number(node, number.map(Number::from))?))
            }
            DeValue::Float(f) => {
                let number = f.as_str().parse().ok().and_then(Number::from_f64);
                Body::Plain(Value::Number(self.number(node, number)?))
            }
            DeValue::Array(items) => {
                Body::List(items.iter().map(|i| self.body(i)).collect::<Option<_>>()?)
            }
            DeValue::Table(table) => {
                let mut out = Vec::new();
                for (key, node) in table {
                    let Ok(name) = Template::parse(key.get_ref()) else {
                        self.reader.invalid(
                            node,
                            "The name of a member of Body has a {{ that does not close.",
                            "Write \"{{ name }}\".",
                        );
                        return None;
                    };
                    out.push((name, self.body(node)?));
                }
                Body::Map(out)
            }
            DeValue::Datetime(_) => {
                self.number(node, None)?;
                return None;
            }
        })
    }

    fn number(&mut self, node: &Node, number: Option<Number>) -> Option<Number> {
        if number.is_none() {
            self.reader
                .invalid(node, "This value has no JSON form.", "Write a string.");
        }
        number
    }
}

/// `{{ next_page }}` alone, or after `key=` when it is a query's.
fn is_page(text: &Template, query: bool) -> bool {
    match text.parts() {
        [Part::Text(key), Part::Name(name)] => query && key.ends_with('=') && name == PAGE,
        [Part::Name(name)] => !query && name == PAGE,
        _ => false,
    }
}

fn page_members(body: &Body) -> usize {
    match body {
        Body::Text(_) | Body::Plain(_) => 0,
        Body::List(items) => items.iter().map(page_members).sum(),
        Body::Map(items) => items
            .iter()
            .map(|(_, item)| match item {
                Body::Text(text) => usize::from(is_page(text, false)),
                item => page_members(item),
            })
            .sum(),
    }
}

/// `GET /path` as the method and the target after it.
fn split_method(request: &Template, methods: &[&'static str]) -> Option<(&'static str, Template)> {
    let [Part::Text(first), rest @ ..] = request.parts() else {
        return None;
    };
    let (method, path) = first.split_once(' ')?;
    let method = methods.iter().find(|m| **m == method)?;
    if !path.starts_with('/') || path.starts_with("//") || path.contains('#') {
        return None;
    }
    let mut parts = vec![Part::Text(path.to_string())];
    parts.extend_from_slice(rest);
    Some((method, Template::from(parts)))
}
