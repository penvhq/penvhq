use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use penv_cloud::CloudKey;
use penv_cloud::error::printable;

use super::Names;
use crate::spec::{Spec, StoreType};

/// What the stores of one address hold, before any of it is joined.
#[derive(Debug)]
pub struct Found {
    /// In the file's order.
    pub stores: Vec<StoreFound>,
}

#[derive(Debug)]
pub struct StoreFound {
    /// Its number in [`Spec::stores`].
    pub store: usize,
    /// The address, the settings and what the Reads captured once. `Write` and
    /// `Unset` may use all of it.
    pub names: Names,
    /// In the vendor's order. Stores that are one place never share a name.
    pub entries: Vec<Entry>,
    /// Names this place gives to something KeepIf does not take, so no variable
    /// may have them.
    pub taken: BTreeSet<String>,
    /// Names that cannot be a variable's.
    pub skipped: Vec<String>,
}

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub value: Held,
    pub standing: Standing,
    /// The captures that belong to this variable.
    pub ids: Names,
    /// A member of the JSON object that `JsonVariablesIn` names.
    pub within: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Held {
    Text(String),
    /// Listed, and never given to penv.
    Withheld,
    /// Listed with no value: null or absent.
    Unset,
    /// An object or a list, which is no variable's value.
    Nested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// This place's own entry.
    Own,
    /// One entry that several places hold: read, never written or unset.
    Joint,
    /// Kept by a later table of KeepIf: read, never written or unset. The name
    /// counts as missing here, so a push adds this place's own entry.
    Shared,
}

impl fmt::Debug for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Held::Text(_) => "Text(..)",
            Held::Withheld => "Withheld",
            Held::Unset => "Unset",
            Held::Nested => "Nested",
        })
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("value", &self.value)
            .field("standing", &self.standing)
            .field("ids", &self.ids.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl StoreFound {
    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == name)
    }
}

impl Found {
    /// One set of keys. A name in both kinds of store is the secret, unless other
    /// places share that and the variable is this place's own.
    pub fn keys(&self, spec: &Spec) -> Vec<CloudKey> {
        let secret = |found: &StoreFound| spec.stores[found.store].kind == StoreType::Secrets;
        let rank = |found, entry: &Entry| (entry.standing != Standing::Shared, secret(found));
        let mut best = BTreeMap::new();
        for (found, entry) in
            (self.stores.iter()).flat_map(|f| f.entries.iter().map(move |e| (f, e)))
        {
            let best = best.entry(&entry.name).or_default();
            *best = rank(found, entry).max(*best);
        }
        let mut keys = Vec::new();
        for found in &self.stores {
            let kept = |entry: &&Entry| rank(found, entry) == best[&entry.name];
            keys.extend(found.entries.iter().filter(kept).map(key));
        }
        keys
    }

    pub fn skipped(&self) -> Vec<String> {
        let skipped = self.stores.iter().flat_map(|found| &found.skipped);
        skipped.cloned().collect()
    }

    /// Names that are there and are not read, because what they name is of
    /// another kind than the file reads. Nobody is told on every read.
    pub fn other_kind(&self) -> Vec<String> {
        let taken: BTreeSet<_> = self.stores.iter().flat_map(|found| &found.taken).collect();
        let read = |name: &str| self.stores.iter().any(|found| found.entry(name).is_some());
        let names = taken.into_iter().filter(|name| !read(name));
        let skipped = self.skipped();
        let names = names.map(|name| printable(name));
        names.filter(|name| !skipped.contains(name)).collect()
    }
}

fn key(entry: &Entry) -> CloudKey {
    CloudKey {
        path: String::new(),
        name: entry.name.clone(),
        kind: None,
        version: None,
        schema: None,
        value: match &entry.value {
            Held::Text(text) => Some(text.clone()),
            Held::Withheld | Held::Unset | Held::Nested => None,
        },
        updated_at: None,
        redacted: entry.value == Held::Withheld,
    }
}
