//! Cases that write: `Set` or `Unset`, what is `Existing`, and what `[Expect]`
//! says of each key. The exchanges are the ones `Write` and `Unset` send.

use std::collections::BTreeMap;
use std::rc::Rc;

use penv_cloud::Address;
use serde_json::{Value, json};
use toml::de::DeTable;

use super::NOW;
use super::canaries::{Canaries, REQUEST_ID};
use super::read::{Replay, Runner};
use crate::case::{Case, Planted};
use crate::diagnostic::{Diagnostic, Position};
use crate::engine::{
    Change, Entry, Held, Interpreter, Names, REFUSALS, Rehearsal, Standing, StoreFound,
};
use crate::provider::{Ask, Fault, Kind, Response};
use crate::reader::Reader;
use crate::spec::{Runs, Spec, Step, Store, StoreType, Write, outcomes};

/// The fields that make a case one that writes.
pub const FIELDS: [&str; 4] = ["Set", "Unset", "NotSensitive", "Existing"];

/// What the case wants of a write.
pub struct Wanted {
    /// Each becomes `{{ fake.KEY }}`.
    set: Vec<String>,
    unset: Vec<String>,
    /// Members of `set` that may go to a store of variables.
    not_sensitive: Vec<String>,
    /// What the plan found, each with `{{ decoy.KEY }}`. No type: the only store.
    existing: Vec<(Option<StoreType>, Vec<String>)>,
    accepted: Vec<String>,
    refused: Vec<String>,
    outcome: Option<String>,
    pending: bool,
}

impl Wanted {
    pub fn planted(&self) -> Vec<Planted> {
        let old = self.existing.iter().flat_map(|(_, keys)| keys);
        let old = old.map(|key| Planted::Decoy(key.clone()));
        let new = self.set.iter().map(|key| Planted::Fake(key.clone()));
        old.chain(new).collect()
    }

    fn exists(&self, key: &String) -> bool {
        self.existing.iter().any(|(_, keys)| keys.contains(key))
    }
}

pub fn parse(reader: &mut Reader, root: &DeTable, expect: &DeTable) -> Option<Wanted> {
    let mut list = |table: &DeTable, name: &str| {
        let node = table.get(name);
        node.map(|node| reader.strings(node, name))
            .unwrap_or_default()
    };
    let [set, unset, not_sensitive] = ["Set", "Unset", "NotSensitive"].map(|f| list(root, f));
    let [accepted, refused] = ["Accepted", "Refused"].map(|field| list(expect, field));
    let mut existing = Vec::new();
    if let Some(node) = root.get("Existing") {
        match node.get_ref().as_table() {
            None => existing.push((None, reader.strings(node, "Existing"))),
            Some(table) => {
                reader.known(table, "Existing", &["secrets", "variables"]);
                for (word, kind) in [
                    ("secrets", StoreType::Secrets),
                    ("variables", StoreType::Variables),
                ] {
                    if let Some(node) = table.get(word) {
                        existing.push((Some(kind), reader.strings(node, word)));
                    }
                }
            }
        }
    }
    reader.known(
        expect,
        "Expect of a case that writes",
        &["Accepted", "Refused", "Outcome", "Pending"],
    );
    let outcome = expect.get("Outcome").and_then(|node| {
        let word = node.get_ref().as_str().unwrap_or_default();
        let known = Kind::outcome(word).is_some()
            || word == Kind::Conflict.word()
            || REFUSALS.contains(&word);
        if !known {
            reader.invalid(
                node,
                "Outcome is not one penv knows.",
                format!(
                    "Use one of: {}, conflict, {}.",
                    outcomes(&Kind::OUTCOMES),
                    REFUSALS.join(", ")
                ),
            );
        }
        known.then(|| word.to_string())
    });
    let pending = expect.get("Pending").is_some_and(|node| {
        let on = node.get_ref().as_bool();
        if on.is_none() {
            reader.invalid(
                node,
                "Pending is not true or false.",
                "Write Pending = true.",
            );
        }
        on.unwrap_or_default()
    });
    if set.is_empty() && unset.is_empty() {
        reader.missing(
            Position::START,
            "Set",
            "Write Set = [\"KEY\"] or Unset = [\"KEY\"], above every table.",
        );
    }
    let stray = not_sensitive.iter().find(|key| !set.contains(key));
    if let (Some(key), Some(node)) = (stray, root.get("NotSensitive")) {
        reader.invalid(
            node,
            format!("NotSensitive holds {key}, and Set does not."),
            "Add it to Set, or remove it.",
        );
    }
    let changed = |key: &&String| set.contains(key) || unset.contains(key);
    let stray = accepted.iter().chain(&refused).find(|key| !changed(key));
    let node = FIELDS.iter().find_map(|field| root.get(*field));
    if let (Some(key), Some(node)) = (stray.cloned(), node) {
        reader.invalid(
            node,
            format!("[Expect] says something of {key}, and the case does not change it."),
            "Correct Accepted and Refused.",
        );
    }
    Some(Wanted {
        set,
        unset,
        not_sensitive,
        existing,
        accepted,
        refused,
        outcome,
        pending,
    })
}

/// The cases a product needs because of what its Writes and Unsets do.
pub fn required(spec: &Spec, name: Option<&str>) -> Vec<&'static str> {
    let stores: Vec<_> = spec.stores_of(name).map(|(_, store)| store).collect();
    let writes: Vec<&Write> = stores.iter().flat_map(|store| &store.writes).collect();
    if writes.is_empty() {
        return Vec::new();
    }
    let document = stores.iter().any(|store| store.is_document());
    let mut steps = steps(&stores);
    let mut out = vec!["write", "write_refused", "unset"];
    if document || writes.iter().any(|write| write.only_if.is_some()) {
        out.push("write_new");
    }
    if document {
        out.push("conflict");
    }
    if writes.iter().any(|w| w.step.runs == Runs::PerVariable) {
        out.push("write_partial");
    }
    if steps.any(|step| !step.fail_if_found.is_empty()) {
        out.push("write_held");
    }
    out
}

/// Every step that writes.
fn steps<'s>(stores: &[&'s Store]) -> impl Iterator<Item = &'s Step> {
    let of = |store: &&'s Store| {
        let store: &'s Store = store;
        let writes = store.writes.iter().map(|write| &write.step);
        writes.chain(&store.unsets).collect::<Vec<_>>()
    };
    stores.iter().flat_map(of).collect::<Vec<_>>().into_iter()
}

impl Runner<'_> {
    pub(super) fn written(
        &self,
        name: &str,
        role: &str,
        case: &Case,
        wanted: &Wanted,
    ) -> Vec<Diagnostic> {
        let file = format!("cases/{name}.toml");
        let mut found = Vec::new();
        let invalid = |at, message: String, fix: &str| {
            Diagnostic::new(&file, at, "case_invalid", message, fix)
        };
        if let Some(fix) = proves_nothing(role, case, wanted) {
            let message = format!("{name} does not prove what a case of this name is for.");
            found.push(invalid(case.expect_at, message, fix));
        }
        let stores: Vec<_> = self.spec.stores_of(case.name.as_deref()).collect();
        if stores.len() > 1 && wanted.existing.iter().any(|(kind, _)| kind.is_none()) {
            found.push(invalid(
                case.expect_at,
                "Existing does not say which store holds each key.".into(),
                "Write Existing = { secrets = [\"KEY\"] }, or variables = [\"KEY\"].",
            ));
        }
        let answers = self.answers(case);
        for (exchange, answer) in case.exchanges.iter().zip(&answers) {
            let json = serde_json::from_slice::<Value>(&answer.body);
            if answer.status < 300 && !answer.body.is_empty() && json.is_err() {
                found.push(invalid(
                    exchange.at,
                    "The response of a good status is not JSON.".into(),
                    "Copy the vendor's documented body, or write \"\" when there is none.",
                ));
            }
        }

        let replay = Replay::new(answers);
        let result = self.rehearse(case, wanted, replay.clone(), None);
        let steps = replay.sent.borrow();
        let steps = steps.iter().map(|request| request.step.clone());
        self.used.borrow_mut().extend(steps);
        found.extend(self.requests(&file, case, &replay.sent.borrow(), role == "write"));
        found.extend(self.in_urls(&replay.sent.borrow()));
        for request in replay.sent.borrow().iter() {
            let planted = wanted.planted();
            let held = |text: &str| {
                let mut values = planted.iter().map(|planted| self.canaries.of(planted));
                values.any(|value| text.contains(Canaries::core(value)))
            };
            if request.headers.iter().any(|(_, text)| held(text)) {
                let field = format!("{}.Headers", request.step);
                found.push(self.leak(&field, "A value is sent in a header."));
            }
        }
        match &result {
            Ok(done) => {
                found.extend(self.compare(case, wanted, done));
                if self
                    .canaries
                    .leaked(&format!("{:?}{:?}", done.plan, done.fault))
                {
                    found.push(self.leak("", "An error or a plan shows a value."));
                }
            }
            Err(fault) => {
                let got = word(Some(fault));
                found.push(self.differs(case, "", "Accepted", json!(wanted.accepted), got));
            }
        }
        found.into_iter().map(|d| d.case(name)).collect()
    }

    /// A Write or Unset that no case sends proves nothing.
    pub(super) fn unused(&self) -> Vec<Diagnostic> {
        let used = self.used.borrow();
        let stores: Vec<_> = self.spec.stores.iter().collect();
        let unused = steps(&stores).filter(|step| !used.contains(&step.field));
        unused
            .map(|step| {
                self.in_spec(
                    &step.field,
                    "step_unused",
                    "No case sends this step, so nothing checks it.".into(),
                    "Add a case in cases/ whose Set or Unset needs it, or remove the step.".into(),
                )
            })
            .collect()
    }

    fn compare(&self, case: &Case, wanted: &Wanted, done: &Rehearsal) -> Vec<Diagnostic> {
        let sorted = |keys: &[String]| {
            let mut keys = keys.to_vec();
            keys.sort();
            json!(keys)
        };
        let field = done.fault.as_ref().and_then(|fault| fault.field.clone());
        let field = field.unwrap_or_default();
        let pairs = [
            ("Accepted", sorted(&wanted.accepted), sorted(&done.accepted)),
            ("Refused", sorted(&wanted.refused), sorted(&done.refused)),
            ("Outcome", json!(wanted.outcome), word(done.fault.as_ref())),
            ("Pending", json!(wanted.pending), json!(done.pending)),
        ];
        let pairs = pairs.into_iter().filter(|(_, wanted, got)| wanted != got);
        pairs
            .map(|(what, wanted, got)| self.differs(case, &field, what, wanted, got))
            .collect()
    }

    fn differs(
        &self,
        case: &Case,
        field: &str,
        what: &str,
        wanted: Value,
        got: Value,
    ) -> Diagnostic {
        let first = self.spec.stores_of(case.name.as_deref());
        let first = first.flat_map(|(_, store)| &store.writes).next();
        let first = first.map(|write| write.step.field.clone());
        let field = if field.is_empty() {
            first.unwrap_or_default()
        } else {
            field.to_string()
        };
        self.in_spec(
            &field,
            "outcome_mismatch",
            format!("{what} is not what the case expects."),
            "Correct the step, or [Expect] if the vendor's docs disagree with it. A key that was not sent is in no list.".into(),
        )
        .evidence(json!({"field": what, "wanted": wanted, "got": got}))
    }

    /// Plans and writes over what the case says is there. `first`: another
    /// value for the first key of `Set`.
    fn rehearse(
        &self,
        case: &Case,
        wanted: &Wanted,
        replay: Rc<Replay>,
        first: Option<&str>,
    ) -> Result<Rehearsal, Fault> {
        let product = case.name.as_deref();
        let at: Address = case.address(self.spec.uses(product, "org"));
        let set = wanted.set.iter().enumerate().map(|(i, key)| Change::Set {
            name: key.clone(),
            value: match first {
                Some(value) if i == 0 => value.to_string(),
                _ => self.canaries.of(&Planted::Fake(key.clone())).to_string(),
            },
            sensitive: !wanted.not_sensitive.contains(key),
        });
        let unset = wanted.unset.iter();
        let unset = unset.map(|key| Change::Unset { name: key.clone() });
        let changes: Vec<_> = set.chain(unset).collect();
        let ask = Ask {
            at: &at,
            environment: &at.environment,
            now: NOW,
        };
        let host = self.host(replay);
        Interpreter::new(self.spec.clone(), product, host)
            .with_request_id(REQUEST_ID)
            .rehearse(&ask, &changes, |names| self.there(product, wanted, names))
    }

    /// The stores as `Existing` has them. An id is its name in the file, and
    /// `-KEY` after it when it belongs to one variable.
    fn there(&self, product: Option<&str>, wanted: &Wanted, names: &Names) -> Vec<StoreFound> {
        let mut out = Vec::new();
        for (i, (store, of)) in self.spec.stores_of(product).enumerate() {
            let mut names = names.clone();
            names.extend(of.once().map(|id| (id.to_string(), id.into())));
            let mut each = of.each();
            each.remove("name");
            let here = wanted.existing.iter().filter(|(kind, _)| match kind {
                Some(kind) => *kind == of.kind,
                None => i == 0,
            });
            let entry = |key: &String| Entry {
                name: key.clone(),
                value: if of.is_write_only() {
                    Held::Withheld
                } else {
                    Held::Text(self.canaries.of(&Planted::Decoy(key.clone())).into())
                },
                standing: Standing::Own,
                ids: (each.iter())
                    .map(|id| (id.clone(), format!("{id}-{key}").into()))
                    .collect(),
                within: of.is_document(),
            };
            out.push(StoreFound {
                store,
                names,
                entries: here.flat_map(|(_, keys)| keys).map(entry).collect(),
                taken: Default::default(),
                skipped: Vec::new(),
            });
        }
        out
    }

    /// What no author writes, over the exchanges of each product's `write`.
    pub(super) fn write_rules(&self) -> Vec<Vec<Diagnostic>> {
        let mut checks = Vec::new();
        for product in self.spec.names() {
            let prefix = product.map(|name| format!("{name}_")).unwrap_or_default();
            let name = format!("{prefix}write");
            let Some(case) = self
                .cases
                .get(&name)
                .filter(|c| c.name.as_deref() == product)
            else {
                continue;
            };
            let crate::case::Expect::Written(wanted) = &case.expect else {
                continue;
            };
            // What the case gets wrong is said once, by the case.
            if self.written(&name, "write", case, wanted).is_empty() {
                self.rules_of(case, wanted, &mut checks);
            }
        }
        checks
    }

    fn rules_of(&self, case: &Case, wanted: &Wanted, checks: &mut Vec<Vec<Diagnostic>>) {
        let good = self.answers(case);
        let stores: Vec<_> = self.spec.stores_of(case.name.as_deref()).collect();
        let writes: Vec<_> = stores.iter().flat_map(|(_, store)| &store.writes).collect();
        let get = writes.iter().map(|write| &write.step);
        let get = get
            .clone()
            .find(|step| step.capture.iter().any(|(name, _)| name == "document"));
        let mut rule = |name: &str, answers: Vec<Response>, first: Option<&str>, holds: &Holds| {
            let replay = Replay::new(answers);
            let result = self.rehearse(case, wanted, replay.clone(), first);
            let (sent, mut found) = (replay.sent.borrow().len(), Vec::new());
            let done = match &result {
                Ok(done) => done,
                Err(_) => return,
            };
            if !holds(done, sent) {
                let got = word(done.fault.as_ref());
                found.push(
                    self.in_spec(
                        "",
                        "rule_broken",
                        format!("The rule {name} does not hold for this provider."),
                        "This is a fault in penv, not in the folder: report it.".into(),
                    )
                    .evidence(json!({"got": got, "accepted": done.accepted, "requests": sent})),
                );
            }
            if self
                .canaries
                .leaked(&format!("{:?}{:?}", done.plan, done.fault))
            {
                found.push(self.leak("", "An error or a plan shows a value."));
            }
            let name = format!("built-in {name}");
            checks.push(found.into_iter().map(|d| d.case(&name)).collect());
        };
        let answer = |status, body: &str| Response {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        };
        let kind = |done: &Rehearsal| done.fault.as_ref().map(|fault| fault.kind);

        let last = good.len().saturating_sub(1);
        let echo: Vec<_> = self.canaries.values.values().collect();
        let echo = json!({ "message": echo, "errors": echo }).to_string();
        // A document is looked at once more, to see what became of it.
        let looks = usize::from(get.is_some());
        let ending = |ends: Response| {
            let mut answers = good[..last].to_vec();
            answers.push(ends);
            answers.extend(good.first().filter(|_| looks > 0).cloned());
            answers
        };
        let most = good.len() + looks;
        rule(
            "write_offline",
            good[..last].to_vec(),
            None,
            &|done, sent| kind(done) == Some(Kind::Offline) && sent <= most,
        );
        for (name, ends, wants) in [
            ("write_unavailable", answer(503, ""), Kind::Unavailable),
            ("write_redirect", answer(307, "{}"), Kind::InvalidResponse),
            ("write_202", answer(202, "{}"), Kind::InvalidResponse),
            ("leak_in_refusal", answer(400, &echo), Kind::InvalidResponse),
        ] {
            rule(name, ending(ends), None, &|done, sent| {
                kind(done) == Some(wants) && sent <= most
            });
        }
        let refuse: BTreeMap<_, _> = writes
            .iter()
            .filter_map(|w| Some((w.refuse.as_ref()?, ())))
            .collect();
        for text in refuse.keys() {
            let value = format!("a{text}b");
            rule(
                "write_refuses_value",
                good.clone(),
                Some(&value),
                &|done, sent| sent == 0 && word(done.fault.as_ref()) == json!("value_refused"),
            );
        }
        let kept = |done: &Rehearsal, _: usize| {
            let keys = done.plan.keys.iter().zip(&wanted.set);
            let mut sensitive = keys.filter(|(_, name)| !wanted.not_sensitive.contains(name));
            sensitive.all(|(key, _)| key.store == Some(StoreType::Secrets))
        };
        rule("sensitive_stays_secret", good.clone(), None, &kept);

        // The first exchange is then the document.
        let first = writes.first().map(|write| &write.step.field);
        let Some(get) = get.filter(|get| stores.len() == 1 && first == Some(&get.field)) else {
            return;
        };
        let stopped = |done: &Rehearsal, sent: usize| {
            kind(done) == Some(Kind::InvalidResponse) && done.accepted.is_empty() && sent == 1
        };
        rule(
            "document_204",
            ending(answer(204, "")),
            None,
            &|done, sent| {
                kind(done) == Some(Kind::InvalidResponse)
                    && done.accepted.is_empty()
                    && sent == good.len()
            },
        );
        let at = |word: &str| {
            let mut capture = get.capture.iter();
            capture
                .find(|(name, _)| name == word)
                .map(|(_, at)| at.text())
        };
        let (Some(document), Some(version)) = (at("document"), at("version")) else {
            return;
        };
        let read: Value = serde_json::from_slice(&good[0].body).unwrap_or_default();
        let whole = read.pointer(&document).cloned().unwrap_or_default();
        let nested = json!({ wanted.set[0].as_str(): {"a": 1} });
        let nested = if whole.is_string() {
            nested.to_string().into()
        } else {
            nested
        };
        for (name, at, value) in [
            ("document_missing", &document, Value::Null),
            ("document_not_json", &document, "plain text".into()),
            ("document_a_list", &document, json!([1])),
            ("document_key_nested", &document, nested),
            ("version_missing", &version, Value::Null),
        ] {
            let mut read = read.clone();
            if let Some(place) = read.pointer_mut(at) {
                *place = value;
            }
            let mut answers = good.clone();
            answers[0] = answer(200, &read.to_string());
            let holds = |done: &Rehearsal, sent: usize| match name {
                "document_key_nested" => done.accepted.is_empty() && sent == 1,
                _ => stopped(done, sent),
            };
            rule(name, answers, None, &holds);
        }
    }
}

type Holds<'h> = dyn Fn(&Rehearsal, usize) -> bool + 'h;

/// How a case says why the writing stopped.
fn word(fault: Option<&Fault>) -> Value {
    let Some(fault) = fault else {
        return Value::Null;
    };
    let code = fault.words.as_ref().map(|words| words.code);
    match code.filter(|code| REFUSALS.contains(code)) {
        Some(code) => code.into(),
        None => fault.kind.word().into(),
    }
}

/// The fix, when a case with a required name leaves out what it is there for.
fn proves_nothing(role: &str, case: &Case, wanted: &Wanted) -> Option<&'static str> {
    let clean = wanted.outcome.is_none() && wanted.refused.is_empty();
    let outcome = wanted.outcome.as_deref();
    let new = |keys: &[String]| {
        keys.iter()
            .any(|key| wanted.set.contains(key) && !wanted.exists(key))
    };
    let (good, fix) = match role {
        "write" => (
            clean && wanted.accepted.iter().any(|key| wanted.set.contains(key)),
            "Give it a Set, and [Expect] with Accepted alone.",
        ),
        "write_new" => (
            clean && new(&wanted.accepted),
            "Give it a key in Set that Existing does not hold, and Accepted.",
        ),
        "unset" => (
            clean && wanted.accepted.iter().any(|key| wanted.unset.contains(key)),
            "Give it an Unset of a key in Existing, and [Expect] with Accepted alone.",
        ),
        "write_refused" => (
            wanted.accepted.is_empty() && outcome.and_then(Kind::outcome).is_some(),
            "Record the vendor's refusal, with Outcome and without Accepted.",
        ),
        "conflict" => (
            outcome == Some(Kind::Conflict.word()),
            "Record a document that changed after it was read, with Outcome = \"conflict\".",
        ),
        "write_partial" => (
            !wanted.accepted.is_empty() && !wanted.refused.is_empty() && outcome.is_some(),
            "Record one key that is accepted and the next one refused, with Outcome.",
        ),
        "write_held" => (
            outcome.is_some() && case.exchanges.last().is_some_and(|e| e.status < 300),
            "Record the good status that carries what FailIfFound finds, with Outcome.",
        ),
        _ => (true, ""),
    };
    (!good).then_some(fix)
}
