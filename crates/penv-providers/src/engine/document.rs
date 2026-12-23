//! A store that is one JSON object: read it, change the planned keys, put it
//! back if nobody else did.

use penv_cloud::b64;
use serde::de::IgnoredAny;
use serde_json::{Map, Number, Value};

use super::plan::{Planned, applies};
use super::read::{captured, is_id};
use super::setup::Session;
use super::write::{Sent, Tried};
use super::{Fallible, Held, Names, Stop, StoreFound, fill, parse};
use crate::provider::Kind;
use crate::spec::{Call, OnlyIf, Step, Store};

struct Document {
    members: Map<String, Value>,
    /// The vendor said there is none.
    missing: bool,
    version: Value,
}

impl Session<'_> {
    /// The keys whose document could not be opened, or has changed, are `Blocked`.
    pub(super) fn document(
        &self,
        store: &Store,
        at: usize,
        found: &StoreFound,
        sets: &[(usize, &Planned)],
        gone: &[(usize, &Planned)],
        sent: &mut Sent,
    ) -> Fallible<()> {
        let result = self.edited(store, at, found, sets, gone, sent);
        if result.is_err() {
            let block = |tried: &mut Tried| {
                if *tried == Tried::No {
                    *tried = Tried::Blocked;
                }
            };
            sets.iter().for_each(|(i, _)| block(&mut sent.sets[*i]));
            gone.iter().for_each(|(i, _)| block(&mut sent.drops[*i]));
        }
        result
    }

    fn edited(
        &self,
        store: &Store,
        at: usize,
        found: &StoreFound,
        sets: &[(usize, &Planned)],
        gone: &[(usize, &Planned)],
        sent: &mut Sent,
    ) -> Fallible<()> {
        let keys: Vec<_> = sets.iter().chain(gone).collect();
        let holds = |step: &Step| step.capture.iter().any(|(name, _)| name == "document");
        let get = store.writes.iter().position(|w| holds(&w.step));
        let (Some(get), false) = (get, keys.is_empty()) else {
            return Ok(());
        };
        let field = &store.writes[get].step.field;
        let mark = |sent: &mut Sent, tried: Tried| {
            sets.iter().for_each(|(i, _)| sent.sets[*i] = tried);
            gone.iter().for_each(|(i, _)| sent.drops[*i] = tried);
        };
        let wanted = |key: &Planned| match (&key.value, key.to == Some(at)) {
            (Some(value), true) => Some(Held::Text(value.clone())),
            _ => None,
        };

        // The version that was written on, and why that did not go through.
        let mut last: Option<(Value, Stop)> = None;
        for attempt in 0..3 {
            let mut names = self.fresh(&found.names)?;
            let opened = store.writes[..get]
                .iter()
                .try_for_each(|write| self.once(&write.step, &mut names))
                .and_then(|()| self.open(store, &store.writes[get].step, &mut names));
            let mut document = match (opened, last.take()) {
                (Ok(document), before) => {
                    last = before;
                    document
                }
                (Err(_), Some((_, first))) => return Err(first),
                (Err(stop), None) => return Err(stop),
            };
            let now = |key: &Planned| self.now(store, &document.members, &key.name);
            if last.is_some() && keys.iter().all(|(_, key)| now(key) == wanted(key)) {
                mark(sent, Tried::Accepted);
                sent.pending = false;
                return Ok(());
            }
            let moved = keys.iter().find(|(_, key)| {
                let before = key.held.iter().find(|(store, _)| *store == at);
                match (before.map(|(_, held)| held), now(key)) {
                    (Some(Held::Withheld), Some(_)) => false,
                    (before, now) => before != now.as_ref(),
                }
            });
            let so = match (attempt, sent.pending) {
                (0, _) => "Nothing was sent.",
                (_, false) => "Yours is not current.",
                (_, true) => {
                    "Yours is not current: a pending copy of it remains, and the next write takes its place."
                }
            };
            if let Some((_, key)) = moved {
                return Err(self.of.conflict(&key.name, so, field));
            }
            // Nobody else wrote, so the vendor has its own reason.
            if let Some((_, stop)) = last.take_if(|(version, _)| *version == document.version) {
                return Err(stop);
            }
            if attempt == 2 {
                return Err(self.of.conflict("Another key", so, field));
            }

            for (_, key) in &keys {
                match wanted(key) {
                    Some(Held::Text(value)) if member_base64(store) => {
                        let value = b64::encode(value.as_bytes());
                        document.members.insert(key.name.clone(), value.into());
                    }
                    Some(Held::Text(value)) => {
                        document.members.insert(key.name.clone(), value.into());
                    }
                    _ => {
                        document.members.remove(&key.name);
                    }
                }
            }
            names.insert("document".into(), Value::Object(document.members));
            let writes = store.writes[get + 1..].iter();
            let writes: Vec<_> = writes
                .filter(|write| match write.only_if {
                    Some(OnlyIf::DocumentMissing) => document.missing,
                    Some(OnlyIf::DocumentExists) => !document.missing,
                    only_if => applies(only_if, true),
                })
                .collect();
            let mut refused = None;
            for (i, write) in writes.iter().enumerate() {
                let Err(stop) = self.put(&write.step, &names, None, true) else {
                    continue;
                };
                let tried = Tried::of(&stop);
                mark(sent, tried);
                sent.pending |= i > 0 || writes.len() > 1 && tried != Tried::Refused;
                refused = Some(stop);
                break;
            }
            let Some(stop) = refused else {
                mark(sent, Tried::Accepted);
                sent.pending = false;
                return Ok(());
            };
            let settled = matches!(
                stop.kind,
                Kind::Auth | Kind::Denied | Kind::RateLimited | Kind::Invalid
            );
            if settled || stop.status.is_some_and(|status| status < 400) {
                return Err(stop);
            }
            last = Some((document.version, stop));
        }
        Ok(())
    }

    /// What the document has for a key, in the words of a read.
    fn now(&self, store: &Store, members: &Map<String, Value>, name: &str) -> Option<Held> {
        Some(match members.get(name)? {
            Value::Null => Held::Unset,
            Value::String(text) if member_base64(store) => b64::decode(text)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map_or(Held::Nested, Held::Text),
            value => fill::plain(value).map_or(Held::Nested, Held::Text),
        })
    }

    /// The document as it is this moment. Only a plain "not found" means none.
    fn open(&self, store: &Store, step: &Step, names: &mut Names) -> Fallible<Document> {
        let field = format!("{}.Capture", step.field);
        let asks = format!("{}.Request", step.field);
        let Call::Http(http) = &step.call else {
            return Err(Stop::new(Kind::Invalid, asks));
        };
        let request = self.request_for(step, http, names, &super::send::Page::First, None)?;
        let response = self.exchange(&request, &asks)?;
        let version = |answer: &Value| {
            let mut capture = step.capture.iter();
            let (_, at) = capture.find(|(name, _)| name == "version")?;
            at.one(answer).filter(|version| is_id(version)).cloned()
        };
        let answer = match self.accept(&response, &asks) {
            Ok(answer) => answer,
            Err(stop) if stop.kind == Kind::NotFound => {
                // A deleted one still has a version.
                let answer = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
                let version = version(&answer).unwrap_or(0.into());
                names.insert("version".into(), version.clone());
                return Ok(Document {
                    members: Map::new(),
                    missing: true,
                    version,
                });
            }
            Err(stop) => return Err(stop),
        };
        self.checked(step, &answer)?;
        let keep = self.keep(step, names)?;
        let mut found = captured(step, &[&answer], &keep).map_err(|stop| match stop.kind {
            Kind::NotFound => Stop::shape(
                &field,
                "The answer has no document or no version where Capture points, so nothing was sent.",
            ),
            _ => stop,
        })?;
        let refused = |message: &str| Err(Stop::shape(&field, message));
        let document = found.remove("document").unwrap_or_default();
        let Some(version) = found.get("version").cloned() else {
            return refused("The answer has no version, so nothing was sent.");
        };
        names.extend(found);
        let whole = String::from_utf8_lossy(&response.body);
        let (text, document) = match document {
            Value::String(text) => {
                let decoded = || String::from_utf8(b64::decode(&text)?).ok();
                let decoded = store.is_base64().then(decoded).flatten();
                let decoded =
                    decoded.filter(|_| serde_json::from_str::<IgnoredAny>(&text).is_err());
                let text = decoded.unwrap_or(text);
                let json = parse::json(text.as_bytes()).map_err(|why| {
                    Stop::shape(&field, format!("The document {why}, so nothing was sent."))
                })?;
                (text, json)
            }
            document => (String::new(), document),
        };
        let Value::Object(members) = document else {
            return refused("The document is not a JSON object of keys, so nothing was sent.");
        };
        // Every key goes back as it came, and parsing would rewrite these.
        if !exact(&whole) || !exact(&text) {
            return refused(
                "The document holds a number penv cannot copy exactly, so nothing was sent.",
            );
        }
        Ok(Document {
            members,
            missing: false,
            version,
        })
    }
}

/// Each member is in base64, not the document as a whole.
fn member_base64(store: &Store) -> bool {
    store.is_base64() && store.list().is_none_or(|read| read.json_in.is_none())
}

/// Whether every number of a JSON text is written again as it stands.
fn exact(json: &str) -> bool {
    let mut rest = json;
    while let Some(at) = rest.find(|c: char| c == '"' || c == '-' || c.is_ascii_digit()) {
        rest = &rest[at..];
        if let Some(text) = rest.strip_prefix('"') {
            let mut escaped = false;
            let end = text.find(|c| {
                let end = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                end
            });
            rest = end.map_or("", |end| &text[end + 1..]);
            continue;
        }
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)));
        let (number, after) = rest.split_at(end.unwrap_or(rest.len()));
        let read = serde_json::from_str::<Number>(number);
        if !read.is_ok_and(|read| read.to_string() == number) {
            return false;
        }
        rest = after;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::exact;

    #[test]
    fn a_number_that_would_change_is_seen() {
        for same in [
            r#"{"a":1,"b":[-2,0.5],"c":"1.10 \" 1e5","d":18446744073709551615}"#,
            "null",
            "",
        ] {
            assert!(exact(same), "{same}");
        }
        for other in [
            "1.10",
            "[1e5]",
            r#"{"a":"\\","b":1.0E2}"#,
            "123456789012345678901",
        ] {
            assert!(!exact(other), "{other}");
        }
    }
}
