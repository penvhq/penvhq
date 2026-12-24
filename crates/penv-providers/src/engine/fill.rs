//! Placeholders into requests. Every value is encoded for the place it lands in.

use std::collections::BTreeSet;

use penv_cloud::api::encode_segment;
use penv_cloud::b64;
use serde_json::{Map, Value};

use super::{Fallible, Names, Stop};
use crate::provider::Kind;
use crate::spec::{Body, Http, Table, Want, has};
use crate::template::{Part, Slot, Template, encode_literal};

pub const PAGE: &str = "next_page";

/// The text of a name that is text, a whole number, true or false.
pub fn plain(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(on) => Some(on.to_string()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

fn value_of<'n>(names: &'n Names, name: &str, field: &str) -> Fallible<&'n Value> {
    names.get(name).ok_or_else(|| {
        Stop::new(Kind::Invalid, field).because(
            format!("{name} has no value here."),
            "Set the variable it comes from.",
        )
    })
}

/// One placeholder as text, through its filter.
pub fn slot(raw: &str, names: &Names, field: &str) -> Fallible<String> {
    let slot = Slot::of(raw);
    let value = value_of(names, slot.name, field)?;
    if slot.filter == Some("json") {
        return Ok(value.to_string());
    }
    // A document in base64 is its JSON in base64.
    if let (Some("base64"), Value::Object(_)) = (slot.filter, value) {
        return Ok(b64::encode(value.to_string().as_bytes()));
    }
    let text = plain(value).ok_or_else(|| {
        Stop::new(Kind::Invalid, field).because(
            format!("{} is not text here.", slot.name),
            "Write it alone, or with | json.",
        )
    })?;
    Ok(match slot.filter {
        Some("base64") => b64::encode(text.as_bytes()),
        _ => text,
    })
}

pub fn text(template: &Template, names: &Names, field: &str) -> Fallible<String> {
    template.render(str::to_string, |raw| slot(raw, names, field))
}

/// The path and query. A query value that waits for a next page is left out.
pub fn target(http: &Http, names: &Names, field: &str) -> Fallible<String> {
    let mut out = http.path.render(encode_literal, |raw| {
        let value = slot(raw, names, field)?;
        let name = Slot::of(raw).name;
        // Only a project spans segments; its parts were checked already.
        let segments: Vec<_> = if name == "project" {
            value.split('/').collect()
        } else {
            vec![value.as_str()]
        };
        if segments.iter().any(|s| s.bytes().all(|b| b == b'.')) {
            return Err(Stop::shape(
                field,
                format!("{name} cannot be one part of a path."),
            ));
        }
        let segments: Vec<_> = segments.into_iter().map(encode_segment).collect();
        Ok(segments.join("/"))
    })?;
    let mut mark = '?';
    for pair in &http.query {
        if pair.uses(PAGE) && !names.contains_key(PAGE) {
            continue;
        }
        out.push(mark);
        mark = '&';
        out.push_str(&pair.render(encode_literal, |raw| {
            slot(raw, names, field).map(|value| encode_segment(&value))
        })?);
    }
    Ok(out)
}

/// `None`: a member that waits for a next page, and is left out.
pub fn body(body: &Body, names: &Names, field: &str) -> Fallible<Option<Value>> {
    Ok(Some(match body {
        Body::Plain(value) => value.clone(),
        Body::Text(text) => match text.alone() {
            Some(alone) if alone.name == PAGE && !names.contains_key(PAGE) => return Ok(None),
            Some(Slot {
                name: "null",
                filter: None,
            }) => Value::Null,
            // A string that is one placeholder keeps its JSON type.
            Some(Slot { name, filter: None }) => value_of(names, name, field)?.clone(),
            _ => Value::String(self::text(text, names, field)?),
        },
        Body::List(items) => {
            let mut out = Vec::new();
            for item in items {
                out.extend(self::body(item, names, field)?);
            }
            Value::Array(out)
        }
        Body::Map(items) => {
            let mut out = Map::new();
            for (key, item) in items {
                if let Some(item) = self::body(item, names, field)? {
                    out.insert(self::text(key, names, field)?, item);
                }
            }
            Value::Object(out)
        }
    }))
}

/// A body with one part for each of `rows`. A row has the names of its variable
/// and the ones all share. `each`: the names that make a part repeat.
pub fn bodies(
    body: &Body,
    names: &Names,
    rows: &[Names],
    each: &BTreeSet<String>,
    field: &str,
) -> Fallible<Value> {
    Ok(match body {
        Body::List(items) => {
            let mut out = Vec::new();
            for item in items {
                if !item.holds(each) || item.repeats(each) {
                    out.push(bodies(item, names, rows, each, field)?);
                    continue;
                }
                for row in rows {
                    out.extend(self::body(item, row, field)?);
                }
            }
            Value::Array(out)
        }
        Body::Map(items) => {
            let mut out = Map::new();
            for (key, item) in items {
                if !has(key, each) || item.repeats(each) {
                    let item = bodies(item, names, rows, each, field)?;
                    out.insert(self::text(key, names, field)?, item);
                    continue;
                }
                for row in rows {
                    if let Some(item) = self::body(item, row, field)? {
                        out.insert(self::text(key, row, field)?, item);
                    }
                }
            }
            Value::Object(out)
        }
        _ => self::body(body, names, field)?.unwrap_or_default(),
    })
}

/// A table of KeepIf or ValueWithheldIf with the address in it.
pub fn table(
    table: &Table,
    names: &Names,
    field: &str,
) -> Fallible<Vec<(crate::pointer::Pointer, Value)>> {
    let mut out = Vec::new();
    for (pointer, want) in table {
        let want = match want {
            Want::Text(text) => Value::String(self::text(text, names, field)?),
            Want::Number(number) => Value::Number(number.clone()),
            Want::Bool(on) => Value::Bool(*on),
        };
        out.push((pointer.clone(), want));
    }
    Ok(out)
}

/// The names and settings a header may use, by text. `None` when an optional
/// value is not set: its whole header is left out.
pub fn header(template: &Template, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
    let parts = template.parts().iter().map(|part| match part {
        Part::Text(text) => Some(text.clone()),
        Part::Name(raw) => {
            let slot = Slot::of(raw);
            let value = lookup(slot.name)?;
            Some(match slot.filter {
                Some("base64") => b64::encode(value.as_bytes()),
                Some(_) => Value::from(value).to_string(),
                None => value,
            })
        }
    });
    parts.collect()
}
