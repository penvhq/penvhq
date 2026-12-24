//! What no single field shows: every placeholder names something, in a place
//! that may hold it, and the stores of a file fit together.

use std::collections::{BTreeMap, BTreeSet};

use super::load::Loader;
use super::step::{Block, OF_A_WRITE};
use super::{ADDRESS, Body, Call, Read, Runs, Spec, Step, Store, StoreType, ValueAt, Write};
use crate::pointer::{Pointer, PointerTemplate};
use crate::template::{Part, Slot, Template};

/// Where a placeholder stands.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Url,
    Headers,
    Request,
    Body,
    Run,
    /// `KeepIf`, `ValueWithheldIf`, `VariablesAt`: the address and nothing else.
    Address,
    NameMatch,
    JsonVariablesIn,
}

struct Known<'s> {
    credentials: BTreeSet<&'s str>,
    /// With whether it is optional.
    settings: BTreeMap<&'s str, bool>,
}

/// What the step around a placeholder knows.
struct Around<'s> {
    block: Option<Block>,
    runs: Runs,
    captured: &'s BTreeSet<String>,
}

impl Loader<'_> {
    pub fn rules(&mut self, spec: &Spec) {
        let known = Known {
            credentials: spec.credentials.iter().map(|v| v.name.as_str()).collect(),
            settings: (spec.settings.iter())
                .map(|v| (v.name.as_str(), v.optional))
                .collect(),
        };
        for name in known.credentials.iter() {
            if known.settings.contains_key(name) {
                self.taken(&format!("Setting.{name}"), name);
            }
        }
        let none = BTreeSet::new();
        let top = Around {
            block: None,
            runs: Runs::Once,
            captured: &none,
        };
        if let Some(url) = &spec.url {
            self.placed("Url", url, Place::Url, &known, &top);
        }
        for (header, value) in &spec.headers {
            let field = format!("Headers.{header}");
            self.placed(&field, value, Place::Headers, &known, &top);
        }
        for store in &spec.stores {
            self.store_names(store, &known);
        }
        if spec.stores.iter().flat_map(Store::steps).any(is_program) {
            self.one_program(spec);
        } else {
            self.unused(spec);
        }
        self.steered(spec);
        self.captures_fit(spec);
        self.stores_fit(spec);
        self.side_by_side(spec);
    }

    fn store_names(&mut self, store: &Store, known: &Known) {
        let mut captured = BTreeSet::new();
        for read in &store.reads {
            let around = Around {
                block: Some(Block::Read),
                runs: read.step.runs,
                captured: &captured,
            };
            self.step_names(&read.step, known, &around);
            let field = |word: &str| format!("{}.{word}", read.step.field);
            let parts = read.variables_at.iter().flat_map(PointerTemplate::parts);
            for part in parts {
                self.placed(&field("VariablesAt"), part, Place::Address, known, &around);
            }
            for text in super::wants(&read.withheld_if) {
                let field = field("ValueWithheldIf");
                self.placed(&field, text, Place::Address, known, &around);
            }
            if let Some(name_match) = &read.name_match {
                let text = &name_match.whole;
                self.placed(&field("NameMatch"), text, Place::NameMatch, known, &around);
            }
            if let Some(text) = &read.json_in {
                let field = field("JsonVariablesIn");
                self.placed(&field, text, Place::JsonVariablesIn, known, &around);
            }
            self.capture(&read.step, known, &mut captured);
        }
        let read = captured;
        let mut captured = read.clone();
        for Write { step, .. } in &store.writes {
            let around = Around {
                block: Some(Block::Write),
                runs: step.runs,
                captured: &captured,
            };
            self.step_names(step, known, &around);
            self.capture(step, known, &mut captured);
        }
        let mut captured = read;
        for step in &store.unsets {
            let around = Around {
                block: Some(Block::Unset),
                runs: step.runs,
                captured: &captured,
            };
            self.step_names(step, known, &around);
            self.capture(step, known, &mut captured);
        }
    }

    fn capture(&mut self, step: &Step, known: &Known, captured: &mut BTreeSet<String>) {
        for (name, _) in &step.capture {
            let other = known.credentials.contains(name.as_str())
                || known.settings.contains_key(name.as_str());
            if !captured.insert(name.clone()) || other {
                self.taken(&format!("{}.Capture", step.field), name);
            }
        }
    }

    fn step_names(&mut self, step: &Step, known: &Known, around: &Around) {
        let field = |word: &str| format!("{}.{word}", step.field);
        match &step.call {
            Call::Http(http) => {
                for text in [&http.path].into_iter().chain(&http.query) {
                    self.placed(&field("Request"), text, Place::Request, known, around);
                }
                if let Some(body) = &http.body {
                    self.body_names(&field("Body"), body, known, around);
                }
            }
            Call::Program(words) => {
                for text in words {
                    self.placed(&field("Run"), text, Place::Run, known, around);
                }
            }
        }
        for (_, text) in &step.headers {
            self.placed(&field("Headers"), text, Place::Headers, known, around);
        }
        let keep = step.keep_if.iter().flat_map(|k| super::wants(&k.tables));
        for text in keep {
            self.placed(&field("KeepIf"), text, Place::Address, known, around);
        }
    }

    fn body_names(&mut self, field: &str, body: &Body, known: &Known, around: &Around) {
        match body {
            // JSON null, which only a whole value can be.
            Body::Text(text)
                if text.alone()
                    == Some(Slot {
                        name: "null",
                        filter: None,
                    }) => {}
            Body::Text(text) => self.placed(field, text, Place::Body, known, around),
            Body::Plain(_) => {}
            Body::List(items) => {
                for item in items {
                    self.body_names(field, item, known, around);
                }
            }
            Body::Map(items) => {
                for (key, item) in items {
                    self.placed(field, key, Place::Body, known, around);
                    self.body_names(field, item, known, around);
                }
            }
        }
    }

    fn placed(&mut self, field: &str, text: &Template, place: Place, known: &Known, at: &Around) {
        for slot in text.slots() {
            if let Some((code, message, fix)) = wrong(field, slot, place, known, at) {
                let at = self.position_of(field);
                self.reader.report(at, code, message, fix);
            }
        }
    }

    /// Where a field is written, or the table it belongs to.
    fn position_of(&self, field: &str) -> crate::diagnostic::Position {
        let mut field = field;
        loop {
            match (self.marks.get(field), field.rfind('.')) {
                (Some(at), _) => return *at,
                (None, Some(dot)) => field = &field[..dot],
                (None, None) => return crate::diagnostic::Position::START,
            }
        }
    }

    fn taken(&mut self, field: &str, name: &str) {
        let at = self.position_of(field);
        self.reader.report(
            at,
            "field_invalid",
            format!("{name} is already the name of something else."),
            "Give it another name.",
        );
    }

    fn one_program(&mut self, spec: &Spec) {
        let steps: Vec<_> = spec.stores.iter().flat_map(Store::steps).collect();
        for step in steps.iter().skip(1) {
            let at = self.position_of(&step.field);
            self.reader.report(
                at,
                "field_invalid",
                "A file with Run has more than one step.",
                "One Read starts the program, and its output is every variable. Remove this.",
            );
        }
        if spec.credentials.is_empty() {
            let at = self.position_of("Credential");
            self.reader.report(
                at,
                "field_missing",
                "The program gets no credential.",
                "Name the vendor's variable under [Credential].",
            );
        }
    }

    fn unused(&mut self, spec: &Spec) {
        let mut used: BTreeSet<String> = BTreeSet::new();
        let headers = spec.headers.iter().map(|(_, text)| text);
        for text in spec.url.iter().chain(headers) {
            used.extend(text.slots().map(|slot| slot.name.to_string()));
        }
        for (_, text) in spec.stores.iter().flat_map(Store::strings) {
            used.extend(text.slots().map(|slot| slot.name.to_string()));
        }
        if spec.sign.is_some() {
            let signer = [
                "access_key_id",
                "secret_access_key",
                "session_token",
                "region",
            ];
            used.extend(signer.map(str::to_string));
        }
        for (section, vars) in [
            ("Credential", &spec.credentials),
            ("Setting", &spec.settings),
        ] {
            for var in vars.iter().filter(|var| !used.contains(&var.name)) {
                let at = self.position(&format!("{section}.{}", var.name));
                self.reader.report(
                    at,
                    "unknown_name",
                    format!("{section}.{} is declared and never used.", var.name),
                    format!("Write {{{{ {} }}}} where it goes, or remove it.", var.name),
                );
            }
        }
    }

    /// Each part of the address reaches every list and every change, or two
    /// addresses would be one.
    fn steered(&mut self, spec: &Spec) {
        // A misspelt {{ project }} is reported once, as what it is.
        if self.reader.found.iter().any(|d| d.code == "unknown_name") {
            return;
        }
        for store in spec.stores.iter().filter(|store| !store.reads.is_empty()) {
            let org = spec.uses(store.name.as_deref(), "org");
            let wanted = ADDRESS.into_iter().filter(|part| *part != "org" || org);
            let wanted: Parts = wanted.collect();
            let mut found = BTreeMap::new();
            let mut read = Parts::new();
            for step in &store.reads {
                let mut parts = asks_with(spec, &step.step, &found);
                parts.extend(chooses_with(step));
                keep(&step.step, &parts, &mut found);
                if step.variables_at.is_some() || step.step.runs == Runs::PerVariable {
                    read.extend(parts);
                }
            }
            for part in wanted.difference(&read) {
                let at = self.position_of(&store.reads[0].step.field);
                self.reader.report(
                    at,
                    "unknown_name",
                    format!(
                        "No Read uses {{{{ {part} }}}}, so every {part} would read the same keys."
                    ),
                    format!("Put {{{{ {part} }}}}, or an id found with it, in the Read that lists the variables: in Request, Body, KeepIf, NameMatch or JsonVariablesIn."),
                );
            }
            let writes: Vec<_> = store.writes.iter().map(|write| &write.step).collect();
            for (word, steps) in [("Write", writes), ("Unset", store.unsets.iter().collect())] {
                let mut found = found.clone();
                for step in steps {
                    let mut parts = asks_with(spec, step, &found);
                    let changes = !step.looks_up() || captures(step, "document");
                    let missing = wanted.difference(&parts).filter(|_| changes);
                    for part in missing {
                        let at = self.position_of(&step.field);
                        self.reader.report(
                            at,
                            "field_invalid",
                            format!("This {word} uses neither {{{{ {part} }}}} nor an id found with it, so penv cannot tell that it touches one {part} only."),
                            format!("Put {{{{ {part} }}}}, or an id a step before it captured there, in Request, Headers or Body."),
                        );
                    }
                    parts.extend(kept_by(step));
                    keep(step, &parts, &mut found);
                }
            }
        }
    }

    /// A step may give the same answer as a Read, and then a Capture could point
    /// at one of the values in it.
    fn captures_fit(&mut self, spec: &Spec) {
        // Each Read that gives values, with where they are in its answer.
        let mut givers: Vec<(&Step, Vec<Pointer>, &str)> = Vec::new();
        // What a list captures is inside one of its entries.
        let mut entries = BTreeMap::new();
        for store in &spec.stores {
            for read in &store.reads {
                let runs = read.step.runs == Runs::PerVariable && read.variables_at.is_none();
                if let Some(value) = read.value_pointer().filter(|_| runs) {
                    givers.push((&read.step, vec![value.clone()], "ValueAt"));
                }
            }
            let Some(list) = store.list() else { continue };
            let Some(rows) = list.variables_at.as_ref().map(PointerTemplate::shape) else {
                continue;
            };
            let values = store.reads.iter().filter_map(Read::value_pointer);
            let mut values: Vec<_> = values.map(|value| rows.join(value)).collect();
            if values.is_empty() && !store.is_write_only() {
                values.push(rows.clone());
            }
            entries.insert(list.step.field.as_str(), rows);
            givers.push((&list.step, values, "a value of VariablesAt"));
        }
        for step in spec.stores.iter().flat_map(Store::steps) {
            let entry = entries.get(step.field.as_str());
            for (giver, values, place) in &givers {
                // What a Read captures beside its own values is checked with it.
                if giver.field == step.field || !same_call(giver, step) {
                    continue;
                }
                for (name, at) in step.capture.iter().filter(|(name, _)| name != "document") {
                    let at = entry.map_or_else(|| at.clone(), |entry| entry.join(at));
                    if values.iter().any(|value| at.touches(value)) {
                        self.holds_a_value(step, name, place);
                    }
                }
            }
            let mut all = step.capture.iter();
            let Some((_, document)) = all.find(|(name, _)| name == "document") else {
                continue;
            };
            for (name, at) in &step.capture {
                if name != "document" && at.touches(document) {
                    self.holds_a_value(step, name, "document");
                }
            }
        }
        // An answer about one variable may repeat its value, whatever was asked.
        for store in &spec.stores {
            let values = store.reads.iter().filter_map(Read::value_pointer);
            let values: Vec<_> = values.filter_map(Pointer::last).collect();
            let writes = store.writes.iter().map(|write| &write.step);
            let steps = writes.chain(&store.unsets);
            for step in steps.filter(|step| step.runs == Runs::PerVariable) {
                for (name, at) in &step.capture {
                    let last = at.last().is_some_and(|last| values.contains(&last));
                    if last && !givers.iter().any(|(giver, ..)| same_call(giver, step)) {
                        self.holds_a_value(step, name, "a field named as in ValueAt");
                    }
                }
            }
        }
    }

    fn stores_fit(&mut self, spec: &Spec) {
        for store in &spec.stores {
            let (block, there, wanted) = match (store.writes.first(), store.unsets.first()) {
                (None, Some(step)) => (step, "an Unset", "Write"),
                (Some(write), None) if !store.is_document() => (&write.step, "a Write", "Unset"),
                _ => continue,
            };
            if is_program(block) {
                continue;
            }
            let at = self.position_of(&block.field);
            self.reader.report(
                at,
                "field_missing",
                format!("This store has {there} and no {wanted}."),
                "A store takes both or is only read: add the one, or remove the other.",
            );
        }
        // Two Type lines swapped by mistake would make secrets readable.
        let withheld = |store: &Store| {
            let list = store.list();
            list.is_some_and(|read| read.value_at == Some(ValueAt::Withheld))
        };
        for (i, store) in spec.stores.iter().enumerate() {
            if store.kind != StoreType::Variables || store.writes.is_empty() || !withheld(store) {
                continue;
            }
            let mut others = spec.stores_of(store.name.as_deref());
            if others.any(|(_, other)| other.kind == StoreType::Secrets && !withheld(other)) {
                let at = self.position(&format!("Store.{i}"));
                self.reader.report(
                    at,
                    "field_invalid",
                    "The store of variables hides its values, and the store of secrets does not.",
                    "The two Type lines are probably swapped.",
                );
            }
        }
    }

    /// Parts of the address with nothing fixed between them: `ab` + `c` and
    /// `a` + `bc` would be one place.
    fn side_by_side(&mut self, spec: &Spec) {
        let headers = spec.headers.iter();
        let headers = headers.map(|(name, text)| (format!("Headers.{name}"), text.clone()));
        let mut seen = BTreeSet::new();
        for (field, text) in headers.chain(spec.stores.iter().flat_map(Store::strings)) {
            // What a filter writes may hold the text that joins it to another part.
            let joined = |slot: &Slot| ADDRESS.contains(&slot.name) || slot.name == "name";
            let slots: Vec<_> = text.slots().filter(joined).collect();
            let several = slots.iter().any(|slot| slot.name != slots[0].name);
            if several
                && let Some(slot) = slots.iter().find(|slot| slot.filter.is_some())
                && seen.insert((field.clone(), slot.name.to_string()))
            {
                let at = self.position_of(&field);
                self.reader.report(
                    at,
                    "field_invalid",
                    format!("{{{{ {} }}}} has a filter and stands beside another part of the address, so two addresses could be one place.", slot.name),
                    "Remove the filter, or give each a string of its own.",
                );
                continue;
            }
            let mut before: Option<&str> = None;
            let mut fixed = false;
            for part in text.parts() {
                let name = match part {
                    Part::Text(_) => {
                        fixed = true;
                        continue;
                    }
                    Part::Name(name) => Slot::of(name).name,
                };
                let address = ADDRESS.contains(&name);
                if !address && name != "name" {
                    // A setting is the same for every address. Another name is not.
                    if !spec.settings.iter().any(|var| var.name == name) {
                        fixed = false;
                    }
                    continue;
                }
                if let Some(before) = before
                    && !fixed
                    && (address || ADDRESS.contains(&before))
                    && before != name
                    && seen.insert((field.clone(), name.to_string()))
                {
                    let at = self.position_of(&field);
                    self.reader.report(
                        at,
                        "field_invalid",
                        format!("{{{{ {before} }}}} and {{{{ {name} }}}} have no fixed text between them, so two addresses could be one place."),
                        "Put text between them that the vendor's name has, such as -.",
                    );
                }
                before = Some(name);
                fixed = false;
            }
        }
    }
}

/// Parts of the address.
type Parts = BTreeSet<&'static str>;
/// The parts that each captured id was found with.
type Ids = BTreeMap<String, Parts>;

fn parts_of(text: &Template) -> impl Iterator<Item = &'static str> {
    ADDRESS.into_iter().filter(|part| text.uses(part))
}

/// The parts a request holds, by themselves or in an id found with them. A
/// header that an unset variable leaves out does not count.
fn asks_with(spec: &Spec, step: &Step, found: &Ids) -> Parts {
    let sent = [".Request", ".Body", ".Run"];
    let mut texts: Vec<Template> = (step.strings().into_iter())
        .filter(|(field, _)| sent.iter().any(|word| field.ends_with(word)))
        .map(|(_, text)| text)
        .collect();
    let own = |name: &str| {
        let mut own = step.headers.iter();
        own.any(|(other, _)| other.eq_ignore_ascii_case(name))
    };
    let top = spec.headers.iter().filter(|(name, _)| !own(name));
    let optional = |name: &str| spec.vars().any(|var| var.optional && var.name == name);
    let headers = top.chain(&step.headers).map(|(_, text)| text);
    texts.extend(
        headers
            .filter(|text| !text.slots().any(|slot| optional(slot.name)))
            .cloned(),
    );
    let mut out = Parts::new();
    for text in &texts {
        out.extend(parts_of(text));
        let ids = text.slots().filter_map(|slot| found.get(slot.name));
        out.extend(ids.flatten());
    }
    out
}

/// The parts that this place's own entries are told by.
fn kept_by(step: &Step) -> Parts {
    let tables = step.keep_if.iter().filter_map(|keep| keep.tables.first());
    let wants = tables.flat_map(|table| super::wants(std::slice::from_ref(table)));
    wants.flat_map(parts_of).collect()
}

/// The parts that pick the variables out of an answer.
fn chooses_with(read: &Read) -> Parts {
    let at = read.variables_at.iter().flat_map(PointerTemplate::parts);
    let name = read.name_match.iter().map(|name| &name.whole);
    let texts = at.chain(name).chain(&read.json_in);
    let mut out = kept_by(&read.step);
    out.extend(texts.flat_map(parts_of));
    out
}

/// The ids a step captures. What a document holds says nothing of its place.
fn keep(step: &Step, parts: &Parts, found: &mut Ids) {
    for (name, _) in &step.capture {
        if !OF_A_WRITE.contains(&name.as_str()) {
            found.insert(name.clone(), parts.clone());
        }
    }
}

fn captures(step: &Step, word: &str) -> bool {
    step.capture.iter().any(|(name, _)| name == word)
}

/// The same method and path, whatever is asked of it.
pub fn same_call(a: &Step, b: &Step) -> bool {
    match (&a.call, &b.call) {
        (Call::Http(a), Call::Http(b)) => a.method == b.method && a.path == b.path,
        _ => false,
    }
}

fn is_program(step: &Step) -> bool {
    matches!(step.call, Call::Program(_))
}

type Wrong = (&'static str, String, &'static str);

/// Why a placeholder may not stand here.
fn wrong(field: &str, slot: Slot, place: Place, known: &Known, at: &Around) -> Option<Wrong> {
    let name = slot.name;
    let shown = format!("{{{{ {name} }}}}");
    let word = field.rsplit('.').next().unwrap_or(field);
    if let Some(filter) = slot.filter
        && !["json", "base64"].contains(&filter)
    {
        return Some((
            "field_invalid",
            format!("{shown} has a filter penv does not have."),
            "Use | json or | base64.",
        ));
    }
    let invalid = |message: String, fix| Some(("field_invalid", message, fix));
    let in_request = matches!(place, Place::Request | Place::Body);
    if ADDRESS.contains(&name) {
        return if place == Place::Url {
            invalid(
                format!("Url uses {shown}, which a repository chooses."),
                "Only a name under [Setting] may choose the host.",
            )
        } else {
            None
        };
    }
    if known.credentials.contains(name) {
        return (place != Place::Headers).then(|| {
            (
                "credential_placement",
                format!("{word} uses the credential {shown}."),
                "A credential travels only in Headers. Move it there.",
            )
        });
    }
    if let Some(optional) = known.settings.get(name) {
        return match place {
            Place::Address => invalid(
                format!("{word} holds {shown}, and takes only the address."),
                "Use {{ org }}, {{ project }} or {{ environment }}.",
            ),
            Place::Headers => None,
            _ if *optional => invalid(
                format!("{word} needs {shown}, which is optional."),
                "Remove Optional: only a header can be left out.",
            ),
            _ => None,
        };
    }
    match name {
        "name" => match (at.block, place) {
            (_, Place::NameMatch) => None,
            (Some(Block::Read), Place::Request | Place::Body) if at.runs != Runs::Once => None,
            (Some(Block::Write | Block::Unset), Place::Request | Place::Body) => None,
            _ => invalid(
                format!("{word} uses {shown}, and no variable is known there."),
                "Use it in Request or Body of a step that runs for each variable.",
            ),
        },
        "value" | "document" => {
            let good = at.block == Some(Block::Write) && place == Place::Body;
            if !good {
                return Some((
                    "value_placement",
                    format!("{word} holds {shown}."),
                    "A value belongs only in the Body of a Write.",
                ));
            }
            (name == "document" && !at.captured.contains("document")).then(|| {
                (
                    "unknown_name",
                    format!("{shown} names nothing here."),
                    "Add a Write before it with Capture = { document = \"/pointer\" }.",
                )
            })
        }
        "next_page" => (!in_request).then(|| {
            (
                "field_invalid",
                format!("{word} holds {shown}."),
                "It goes in Request or Body.",
            )
        }),
        "request_id" => {
            let writes = matches!(at.block, Some(Block::Write | Block::Unset));
            (!(writes && (in_request || place == Place::Headers))).then(|| {
                (
                    "field_invalid",
                    format!("{word} holds {shown}."),
                    "It is made for a Write or an Unset, in Request, Headers or Body.",
                )
            })
        }
        "null" => invalid(
            format!("{word} holds {shown} beside other text, or outside a value of Body."),
            "Write it alone: key = \"{{ null }}\".",
        ),
        _ if at.captured.contains(name) => match place {
            Place::Request | Place::Body | Place::Headers => None,
            _ => invalid(
                format!("{word} holds {shown}, which a step captured."),
                "Use a captured name in Request, Body or Headers.",
            ),
        },
        _ => Some((
            "unknown_name",
            format!("{shown} names nothing here."),
            "Use org, project, environment, a name under [Credential] or [Setting], or one an earlier step captured.",
        )),
    }
}
