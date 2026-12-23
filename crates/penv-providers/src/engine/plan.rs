//! What a write does to each key, decided from what is there now. Nothing here
//! sends anything.

use std::collections::BTreeSet;
use std::fmt;

use penv_cloud::Address;
use penv_cloud::error::printable;

use super::{Entry, Found, Held, Interpreter, Standing, StoreFound};
use crate::provider::Words;
use crate::spec::{OnlyIf, Spec, Step, Store, StoreType, Write};
use crate::template::Template;

/// One key a person wants changed.
#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    Set {
        name: String,
        value: String,
        /// What `penv ls` shows. A sensitive key never goes to a store of variables.
        sensitive: bool,
    },
    Unset {
        name: String,
    },
}

impl Change {
    pub fn name(&self) -> &str {
        match self {
            Change::Set { name, .. } | Change::Unset { name } => name,
        }
    }
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Change::Set { name, .. } => f
                .debug_struct("Set")
                .field("name", name)
                .finish_non_exhaustive(),
            Change::Unset { name } => f.debug_struct("Unset").field("name", name).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    New,
    Replace,
    /// The vendor has this value already. Nothing is sent.
    Same,
    /// An unset of a key that is not there. Nothing is sent.
    NotHere,
    Delete,
    /// A plain key in a store penv only reads, with another value. Nothing is sent.
    LeftAlone,
}

impl Action {
    pub fn word(self) -> &'static str {
        match self {
            Action::New => "new",
            Action::Replace => "replace",
            Action::Same => "same",
            Action::NotHere => "not here",
            Action::Delete => "delete",
            Action::LeftAlone => "left alone",
        }
    }

    pub fn sends(self) -> bool {
        matches!(self, Action::New | Action::Replace | Action::Delete)
    }
}

/// What a person should know about a key before saying yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// A plain key that is kept as a secret: no store of variables takes it.
    KeptAsSecret,
    /// It is a readable variable now, and the write moves it to the secrets.
    /// Whoever could read it has seen the old value.
    WasReadable,
    /// The same, but a secret whose value penv cannot see was there before, so
    /// nothing would show that the new one arrived.
    CopyStays,
    /// The value that other places share stays as it is for them.
    SharedStays,
}

impl Note {
    pub fn words(self) -> &'static str {
        match self {
            Note::KeptAsSecret => "kept as a secret",
            Note::WasReadable => "from variables, where it was readable: rotate it",
            Note::CopyStays => {
                "a secret already, so the readable copy in variables stays: delete it there, and rotate it"
            }
            Note::SharedStays => "the shared value stays for other places",
        }
    }
}

/// One key of a [`Plan`]. It never shows a value.
#[derive(Clone, PartialEq, Eq)]
pub struct Planned {
    pub name: String,
    pub action: Action,
    /// The type of the store that is written, or that holds the key.
    pub store: Option<StoreType>,
    pub notes: Vec<Note>,
    /// Why nothing may be sent. One refused key stops the whole plan.
    pub refused: Option<Words>,
    /// Written as part of one document, read and put back whole.
    pub document: bool,
    /// Whether the vendor gives the value back, so penv can compare it.
    pub read_back: bool,
    pub(super) value: Option<String>,
    /// The store it goes to, by its place in what was found.
    pub(super) to: Option<usize>,
    /// The stores it is taken out of: a delete, or the readable copy of a move.
    pub(super) drops: Vec<usize>,
    /// What each store holds for it now, without what other places share.
    pub(super) held: Vec<(usize, Held)>,
}

impl fmt::Debug for Planned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Planned")
            .field("name", &self.name)
            .field("action", &self.action)
            .field("store", &self.store)
            .field("notes", &self.notes)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

/// What [`super::Interpreter::apply`] will do, for a person to say yes to.
pub struct Plan {
    /// One for each change, in its order.
    pub keys: Vec<Planned>,
    /// Keys the vendor has that no change names. They stay.
    pub stays: Vec<String>,
    /// [`Found::other_kind`].
    pub other_kind: Vec<String>,
    /// Nothing is there yet, which an address with a mistake in it also says.
    pub empty: bool,
    pub(super) at: (Address, String),
    pub(super) changes: Vec<Change>,
    pub(super) found: Vec<StoreFound>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("keys", &self.keys)
            .field("stays", &self.stays)
            .field("other_kind", &self.other_kind)
            .field("empty", &self.empty)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// The keys that something is sent for.
    pub fn writes(&self) -> impl Iterator<Item = &Planned> {
        self.keys.iter().filter(|key| key.action.sends())
    }

    /// The keys that stop the plan.
    pub fn refused(&self) -> impl Iterator<Item = &Planned> {
        self.keys.iter().filter(|key| key.refused.is_some())
    }

    pub(super) fn new(
        of: &Interpreter,
        at: (Address, String),
        found: Found,
        changes: &[Change],
    ) -> Plan {
        let other_kind = found.other_kind();
        let found = found.stores;
        let names: BTreeSet<_> = changes.iter().map(Change::name).collect();
        let mut stays = Vec::new();
        for entry in found.iter().flat_map(|store| &store.entries) {
            if !names.contains(entry.name.as_str()) && !stays.contains(&entry.name) {
                stays.push(entry.name.clone());
            }
        }
        Plan {
            keys: decide(of, &found, changes),
            stays,
            other_kind,
            empty: found.iter().all(|store| store.entries.is_empty()),
            at,
            changes: changes.to_vec(),
            found,
        }
    }
}

/// Whether a step runs for a variable that is there, or is not.
pub(super) fn applies(only_if: Option<OnlyIf>, exists: bool) -> bool {
    match only_if {
        Some(OnlyIf::VariableMissing) => !exists,
        Some(OnlyIf::VariableExists) => exists,
        _ => true,
    }
}

pub(super) fn decide(of: &Interpreter, found: &[StoreFound], changes: &[Change]) -> Vec<Planned> {
    let place = Place {
        spec: &of.spec,
        found,
    };
    let planned = changes.iter().map(|change| {
        let name = change.name();
        let mut others = changes.iter().map(Change::name);
        let mut key = Planned {
            name: name.to_string(),
            action: Action::New,
            store: None,
            notes: Vec::new(),
            refused: None,
            document: false,
            read_back: false,
            value: None,
            to: None,
            drops: Vec::new(),
            held: Vec::new(),
        };
        let result = if !of.takes(name) {
            key.name = printable(name);
            Err(words(
                "name_refused",
                format!("{} is not a variable's name.", key.name),
                "Use letters, digits and _, and no digit first.",
            ))
        } else if others.clone().filter(|other| *other == name).count() > 1 {
            Err(words(
                "name_refused",
                format!("{name} is changed twice."),
                "Keep one.",
            ))
        } else if others.any(|other| twins(other, name)) {
            Err(place.twin(name))
        } else {
            match change {
                Change::Set {
                    value, sensitive, ..
                } => place.set(&mut key, value, *sensitive),
                Change::Unset { .. } => place.unset(&mut key),
            }
        };
        key.refused = result.err();
        key
    });
    planned.collect()
}

/// Why a key may not be written, as a code. Nothing is sent then.
pub(crate) const REFUSALS: [&str; 11] = [
    "value_refused",
    "is_secret",
    "read_only",
    "shared_value",
    "name_taken",
    "name_refused",
    "no_store",
    "no_write",
    "no_id",
    "not_text",
    "kept_elsewhere",
];

struct Place<'a> {
    spec: &'a Spec,
    found: &'a [StoreFound],
}

impl Place<'_> {
    fn store(&self, at: usize) -> &Store {
        &self.spec.stores[self.found[at].store]
    }

    fn set(&self, key: &mut Planned, value: &str, sensitive: bool) -> Result<(), Words> {
        let name = key.name.clone();
        let title = &self.spec.title;
        let writable = |kind| {
            let mut all = 0..self.found.len();
            all.find(|at| self.store(*at).kind == kind && !self.store(*at).writes.is_empty())
        };
        let secrets = writable(StoreType::Secrets);
        let to = if sensitive {
            secrets
        } else {
            writable(StoreType::Variables).or(secrets)
        };
        let Some(to) = to else {
            return Err(words(
                "no_store",
                format!("penv cannot store {name} in {title} as a secret."),
                "Mark it @sensitive=false if it is none, or set it in the vendor's own app.",
            ));
        };
        let store = self.store(to);
        key.store = Some(store.kind);
        key.document = store.is_document();
        key.read_back = !store.is_write_only();
        key.value = Some(value.to_string());
        key.to = Some(to);
        if !sensitive && store.kind == StoreType::Secrets {
            key.notes.push(Note::KeptAsSecret);
        }
        self.holds(key)?;

        for (at, held) in key.held.clone().iter().filter(|(at, _)| *at != to) {
            let other = self.store(*at);
            if other.kind == StoreType::Secrets {
                return Err(words(
                    "is_secret",
                    format!("{name} is a secret in {title}, and penv never makes one readable."),
                    format!("Run penv unset {name} first, then try again."),
                ));
            }
            if other.writes.is_empty() {
                if sensitive {
                    return Err(self.not_ours(&name));
                }
                key.store = Some(other.kind);
                key.notes.clear();
                key.to = None;
                key.action = match held {
                    Held::Text(text) if text == value => Action::Same,
                    _ => Action::LeftAlone,
                };
                return Ok(());
            }
            // In one place the write is the move.
            if other.place == store.place {
                key.notes.push(Note::WasReadable);
            } else if key.held.contains(&(to, Held::Withheld)) {
                key.notes.push(Note::CopyStays);
            } else {
                key.notes.push(Note::WasReadable);
                key.drops.push(*at);
            }
        }
        if self.found[to].taken.contains(&name) {
            return Err(words(
                "name_taken",
                format!("{title} already uses {name} for something that is not a variable."),
                "Rename the variable, or that thing.",
            ));
        }
        let mut names = self.found.iter().flat_map(|found| {
            let entries = found.entries.iter().map(|entry| &entry.name);
            entries.chain(&found.taken)
        });
        if key.held.is_empty() && names.any(|other| twins(other, &name)) {
            return Err(self.twin(&name));
        }

        let same = |(at, _): &&(usize, Held)| self.store(*at).place == store.place;
        let exists = key.held.iter().find(same);
        key.action = if exists.is_some() {
            Action::Replace
        } else {
            Action::New
        };
        let equal = matches!(exists, Some((at, Held::Text(text))) if *at == to && text == value);
        if equal && key.drops.is_empty() {
            key.action = Action::Same;
            return Ok(());
        }

        let writes = store.writes.iter();
        let runs: Vec<&Write> = writes
            .filter(|write| applies(write.only_if, exists.is_some()))
            .collect();
        let sent = BTreeSet::from(["value".to_string(), "document".into()]);
        if !runs.iter().any(|write| write.step.asks_with(&sent)) {
            return Err(words(
                "no_write",
                format!("penv has no way to {} {name} in {title}.", {
                    if exists.is_some() { "replace" } else { "add" }
                }),
                "Set it in the vendor's own app.",
            ));
        }
        let refuse = runs.iter().filter_map(|write| write.refuse.as_deref());
        for text in refuse {
            if value.contains(text) {
                return Err(words(
                    "value_refused",
                    format!("{name} holds \"{text}\", which {title} does not keep as text."),
                    format!("Remove \"{text}\" from the value."),
                ));
            }
        }
        self.ids(&name, to, runs.iter().map(|write| &write.step))?;
        for at in &key.drops {
            self.ids(&name, *at, self.store(*at).unsets.iter())?;
        }
        Ok(())
    }

    fn unset(&self, key: &mut Planned) -> Result<(), Words> {
        key.action = Action::Delete;
        self.holds(key)?;
        let name = &key.name;
        let Some((first, _)) = key.held.first() else {
            if key.notes.contains(&Note::SharedStays) {
                return Err(self.shared(name));
            }
            key.action = Action::NotHere;
            return Ok(());
        };
        key.store = Some(self.store(*first).kind);
        key.read_back = true;
        for (at, _) in &key.held {
            let store = self.store(*at);
            key.document |= store.is_document();
            if store.writes.is_empty() {
                return Err(self.not_ours(name));
            }
            self.ids(name, *at, store.unsets.iter())?;
            key.drops.push(*at);
        }
        Ok(())
    }

    /// What every store has for a key, when none of it stops the plan.
    fn holds(&self, key: &mut Planned) -> Result<(), Words> {
        let name = key.name.clone();
        let title = &self.spec.title;
        for (at, found) in self.found.iter().enumerate() {
            let Some(entry) = found.entry(&name) else {
                continue;
            };
            match entry.standing {
                Standing::Shared => {
                    key.notes.push(Note::SharedStays);
                    continue;
                }
                Standing::Joint => return Err(self.shared(&name)),
                Standing::Own => key.held.push((at, entry.value.clone())),
            }
            let store = self.store(at);
            if store.writes.is_empty() {
                continue;
            }
            let object = store.list().is_some_and(|read| read.json_in.is_some());
            if object && entry.within != store.is_document() {
                let (is, not) = if entry.within {
                    ("part of one JSON secret", "secrets of their own")
                } else {
                    ("a secret of its own", "one JSON secret")
                };
                return Err(words(
                    "kept_elsewhere",
                    format!("{name} is {is} in {title}, and penv writes {not} there."),
                    "Change it in the vendor's own app.",
                ));
            }
            if store.is_document() && entry.value == Held::Nested {
                return Err(words(
                    "not_text",
                    format!("{name} is an object or a list in {title}, and penv writes text."),
                    "Change it in the vendor's own app.",
                ));
            }
        }
        Ok(())
    }

    /// Every id the steps ask with. An entry the vendor told less about has none.
    fn ids<'s>(
        &self,
        name: &str,
        at: usize,
        steps: impl Iterator<Item = &'s Step>,
    ) -> Result<(), Words> {
        let mut each = self.store(at).each();
        each.remove("name");
        if let Some(entry) = own(self.spec, self.found, at, name) {
            each.retain(|id| !entry.ids.contains_key(id));
        }
        let title = &self.spec.title;
        let steps: Vec<_> = steps.collect();
        let mut names = self.found[at].names.clone();
        names.insert("name".into(), name.into());
        let text = |text: &Template| super::fill::text(text, &names, "Body").ok();
        let mut bodies = steps.iter().filter_map(|step| step.body());
        if bodies.any(|body| body.hides(&text)) {
            return Err(words(
                "name_taken",
                format!("{title} takes something that is not a variable under the name {name}."),
                "Rename the variable.",
            ));
        }
        if !each.is_empty() && steps.iter().any(|step| step.asks_with(&each)) {
            return Err(words(
                "no_id",
                format!("{title} does not tell penv enough about its {name} to change it."),
                "Change it in the vendor's own app.",
            ));
        }
        Ok(())
    }

    fn shared(&self, name: &str) -> Words {
        words(
            "shared_value",
            format!(
                "Other places share the {name} that {} has here, so penv does not change it.",
                self.spec.title
            ),
            "Change it in the vendor's own app.",
        )
    }

    fn not_ours(&self, name: &str) -> Words {
        words(
            "read_only",
            format!(
                "{name} is a variable in {}, in a store penv only reads.",
                self.spec.title
            ),
            "Remove it there first, in the vendor's own app or config file.",
        )
    }

    fn twin(&self, name: &str) -> Words {
        words(
            "name_refused",
            format!("{name} differs from another key only in upper and lower case."),
            "Rename one of the two.",
        )
    }
}

/// This place's own entry, whichever of its stores holds it.
pub(super) fn own<'f>(
    spec: &Spec,
    found: &'f [StoreFound],
    at: usize,
    name: &str,
) -> Option<&'f Entry> {
    let place = |found: &StoreFound| spec.stores[found.store].place;
    let here = place(&found[at]);
    let mut entries =
        (found.iter().filter(|store| place(store) == here)).filter_map(|store| store.entry(name));
    entries.find(|entry| entry.standing == Standing::Own)
}

fn twins(a: &str, b: &str) -> bool {
    a != b && a.eq_ignore_ascii_case(b)
}

fn words(code: &'static str, message: impl Into<String>, fix: impl Into<String>) -> Words {
    Words {
        code,
        message: message.into(),
        fix: fix.into(),
    }
}
