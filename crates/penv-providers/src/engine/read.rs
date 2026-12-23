//! From the stores' Reads to their variables: the lists first, then which
//! entry of several counts, then the values asked for one by one.

use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::b64;
use penv_cloud::error::printable;
use serde_json::{Number, Value};

use super::send::Rows;
use super::setup::Session;
use super::{Entry, Fallible, Held, Interpreter, Names, Standing, Stop, StoreFound, fill, parse};
use crate::pointer::Pointer;
use crate::provider::Kind;
use crate::spec::{Call, Keep, Read, Runs, Step, Store, ValueAt, Want};

/// Each is one request, so a list read one by one stops here.
const MAX_ITEMS: usize = 1000;

pub(super) type Tables = Vec<Vec<(Pointer, Value)>>;

/// One entry of a list that KeepIf and NameMatch kept.
struct Row {
    /// The store that kept it, by its place among the ones read.
    store: usize,
    /// `None`: a JSON object of variables whose value is still to be asked for.
    name: Option<String>,
    /// The table of KeepIf that kept it, from 0.
    rank: usize,
    /// Kept through one member of a longer list.
    joint: bool,
    /// A member of the object JsonVariablesIn names.
    within: bool,
    // Raised only for the entry that counts.
    value: Fallible<Held>,
    ids: Fallible<Names>,
}

/// What one store's list gave.
#[derive(Default)]
struct Listed {
    names: Names,
    rows: Vec<Row>,
    /// Of this place, and dropped by a KeepIf for what they are.
    dropped: BTreeSet<String>,
    skipped: Vec<String>,
    /// The field that only takes some names, when it took none.
    unmatched: Option<String>,
}

impl Session<'_> {
    pub(super) fn find(&self, pushing: bool) -> Fallible<Vec<StoreFound>> {
        let name = self.of.name.as_deref();
        let stores: Vec<(usize, &Store)> = self.of.spec.stores_of(name).collect();
        let mut lists = Vec::new();
        for (i, (_, store)) in stores.iter().enumerate() {
            let listed = match self.list(i, store, pushing) {
                // A document that is not there yet is one a write can make.
                Err(stop) if pushing && store.is_document() && stop.kind == Kind::NotFound => {
                    Listed {
                        names: self.names.clone(),
                        ..Listed::default()
                    }
                }
                listed => listed?,
            };
            lists.push(listed);
        }
        // A namespace made of names exists only through its variables.
        if !pushing
            && let Some(field) = lists
                .iter()
                .map(|l| l.unmatched.clone())
                .collect::<Option<Vec<_>>>()
        {
            let field = field.into_iter().next().unwrap_or_default();
            return Err(Stop::new(Kind::NotFound, field));
        }

        let place = |row: &Row| stores[row.store].1.place;
        let rows = lists.iter_mut().flat_map(|l| std::mem::take(&mut l.rows));
        let mut rows = choose(rows.collect(), &place).map_err(|i| two(stores[i].1))?;
        for (i, (_, store)) in stores.iter().enumerate() {
            let one = store
                .reads
                .iter()
                .find(|r| r.step.runs == Runs::PerVariable);
            if let Some(read) = one {
                let mine = rows.iter_mut().filter(|row| row.store == i);
                self.ask_each(read, &lists[i].names, mine.collect())?;
            }
        }
        let mut whole = Vec::new();
        for row in rows {
            if row.name.is_some() {
                whole.push(row);
            } else {
                let listed = &mut lists[row.store];
                let list = stores[row.store].1.list().map(|read| &read.step.field);
                let field = format!("{}.JsonVariablesIn", list.cloned().unwrap_or_default());
                whole.extend(expand(self.of, row, &field, &mut listed.skipped)?);
            }
        }
        let rows = choose(whole, &place).map_err(|i| two(stores[i].1))?;

        let kept = |at: usize| {
            let kept = rows.iter().filter(move |row| place(row) == at);
            kept.filter_map(|row| row.name.clone())
                .collect::<BTreeSet<_>>()
        };
        let mut out = Vec::new();
        for ((store, of), listed) in stores.iter().zip(&lists) {
            let mates = stores.iter().zip(&lists);
            let mates = mates.filter(|((_, other), _)| other.place == of.place);
            let dropped = mates.flat_map(|(_, listed)| listed.dropped.iter().cloned());
            let kept = kept(of.place);
            out.push(StoreFound {
                store: *store,
                names: listed.names.clone(),
                entries: Vec::new(),
                taken: dropped.filter(|name| !kept.contains(name)).collect(),
                skipped: listed.skipped.clone(),
            });
        }
        for row in rows {
            out[row.store].entries.push(Entry {
                name: row.name.unwrap_or_default(),
                value: row.value?,
                standing: match (row.rank, row.joint) {
                    (0, false) => Standing::Own,
                    (0, true) => Standing::Joint,
                    _ => Standing::Shared,
                },
                ids: row.ids?,
                within: row.within,
            });
        }
        Ok(out)
    }

    /// Every Read of a store that is asked once.
    fn list(&self, at: usize, store: &Store, pushing: bool) -> Fallible<Listed> {
        let mut listed = Listed {
            names: self.names.clone(),
            ..Listed::default()
        };
        let one = store
            .reads
            .iter()
            .find(|r| r.step.runs == Runs::PerVariable);
        let later = one.is_some_and(|read| read.value_at.is_some());
        for read in &store.reads {
            if read.step.runs == Runs::PerVariable {
                continue;
            }
            if read.variables_at.is_some() {
                self.collect(at, read, later, pushing, &mut listed)?;
                continue;
            }
            let captured = self.capture(&read.step, &listed.names)?;
            listed.names.extend(captured);
        }
        Ok(listed)
    }

    fn collect(
        &self,
        store: usize,
        read: &Read,
        later: bool,
        pushing: bool,
        out: &mut Listed,
    ) -> Fallible<()> {
        let field = |word: &str| format!("{}.{word}", read.step.field);
        let Some(at) = &read.variables_at else {
            return Ok(());
        };
        let names = out.names.clone();
        let at = at.render(|raw| fill::slot(raw, &names, &field("VariablesAt")))?;
        let lists = || Rows {
            at: &at,
            names: read.name_at.as_ref(),
            field: field("VariablesAt"),
            null_is_empty: pushing,
        };
        let only = Only::new(read, &names)?;
        let keep = self.tables(read.step.keep_if.as_ref(), &names, &field("KeepIf"))?;
        let withheld = Keep {
            tables: read.withheld_if.clone(),
            ranked: false,
        };
        let withheld = self.tables(Some(&withheld), &names, &field("ValueWithheldIf"))?;
        let ranked = read.step.keep_if.as_ref().is_some_and(|keep| keep.ranked);
        let place = self.place(read);
        let mut matched = false;

        for answer in self.answers(&read.step, &names, Some(lists()))?.iter() {
            for (path, row) in lists().entries(answer)? {
                let name = match &read.name_at {
                    None => Some(path.last()),
                    Some(at) => at.one(row).and_then(Value::as_str).map(str::to_string),
                };
                let fit = match &name {
                    Some(name) => only.fit(name),
                    None => Fit::Key(""),
                };
                if matches!(fit, Fit::Dropped) {
                    continue;
                }
                matched = true;
                let kept = rank(&keep, ranked, row, &field("KeepIf"))?;
                let Some((rank, joint)) = kept else {
                    if let (Fit::Key(key), true) = (&fit, name.is_some())
                        && is_here(&place, &keep, row)?
                    {
                        out.dropped.insert(key.to_string());
                    }
                    continue;
                };
                if name.is_none() {
                    return Err(Stop::shape(
                        field("NameAt"),
                        "An entry has no name where NameAt points.",
                    ));
                }
                let mut entry = Row {
                    store,
                    name: None,
                    rank,
                    joint,
                    within: false,
                    value: Ok(Held::Unset),
                    ids: ids(read, row),
                };
                match fit {
                    // Checked first: an error may show a key's name, never what else was found there.
                    Fit::Key(key) if !self.of.takes(key) => out.skipped.push(printable(key)),
                    Fit::Key(key) => {
                        entry.value = held(read, &withheld, key, row, later);
                        entry.name = Some(key.to_string());
                        out.rows.push(entry);
                    }
                    Fit::Json => {
                        entry.value = held(read, &withheld, "The object", row, later);
                        if later {
                            out.rows.push(entry);
                        } else {
                            let field = field("JsonVariablesIn");
                            out.rows
                                .extend(expand(self.of, entry, &field, &mut out.skipped)?);
                        }
                    }
                    Fit::Dropped => {}
                }
            }
        }
        if !matched && (read.name_match.is_some() || read.json_in.is_some()) {
            out.unmatched = Some(field(match read.step.call {
                Call::Http(_) => "Request",
                Call::Program(_) => "Run",
            }));
        }
        Ok(())
    }

    /// The Read that is asked once for each variable.
    fn ask_each(&self, read: &Read, names: &Names, rows: Vec<&mut Row>) -> Fallible<()> {
        let field = |word: &str| format!("{}.{word}", read.step.field);
        let wanted: Vec<_> = rows
            .into_iter()
            .filter(|row| !matches!(row.value, Ok(Held::Withheld)))
            .collect();
        if wanted.len() > MAX_ITEMS {
            return Err(Stop::shape(
                field("Request"),
                format!(
                    "The list has more than {MAX_ITEMS} keys, and each is read with a request of its own."
                ),
            ));
        }
        for row in wanted {
            let mut ids = std::mem::replace(&mut row.ids, Ok(Names::new()))?;
            let mut all = names.clone();
            all.extend(ids.clone());
            if let Some(name) = &row.name {
                all.insert("name".into(), name.clone().into());
            }
            let answer = self.answer(&read.step, &all)?;
            ids.extend(captured(&read.step, &[&answer], &Tables::new())?);
            row.ids = Ok(ids);
            if read.value_at.is_some() {
                let withheld = Keep {
                    tables: read.withheld_if.clone(),
                    ranked: false,
                };
                let withheld = self.tables(Some(&withheld), names, &field("ValueWithheldIf"))?;
                let name = row.name.as_deref().unwrap_or("The object");
                row.value = Ok(held(read, &withheld, name, &answer, false)?);
            }
        }
        Ok(())
    }

    /// A step that is asked once, and what its Capture finds in all its pages.
    pub(super) fn capture(&self, step: &Step, names: &Names) -> Fallible<Names> {
        let star = step.capture.iter().find_map(|(_, pointer)| pointer.rows());
        let rows = star.as_ref().map(|(rows, rest)| Rows {
            at: rows,
            names: Some(rest),
            field: format!("{}.Capture", step.field),
            null_is_empty: false,
        });
        let keep = self.keep(step, names)?;
        let answers = self.answers(step, names, rows)?;
        captured(step, &answers.iter().collect::<Vec<_>>(), &keep)
    }

    /// What KeepIf compares with the address, or with an id found by it.
    fn place<'r>(&self, read: &'r Read) -> Vec<&'r Pointer> {
        let settings = &self.of.spec.settings;
        let of_place = |want: &Want| match want {
            Want::Text(text) => {
                let mut slots = text.slots();
                slots.any(|slot| settings.iter().all(|setting| setting.name != slot.name))
            }
            _ => false,
        };
        let tables = read.step.keep_if.iter().flat_map(|keep| &keep.tables);
        let wants = tables.flatten().filter(|(_, want)| of_place(want));
        wants.map(|(pointer, _)| pointer).collect()
    }

    pub(super) fn keep(&self, step: &Step, names: &Names) -> Fallible<Tables> {
        let field = format!("{}.KeepIf", step.field);
        self.tables(step.keep_if.as_ref(), names, &field)
    }

    fn tables(&self, keep: Option<&Keep>, names: &Names, field: &str) -> Fallible<Tables> {
        let tables = keep.iter().flat_map(|keep| &keep.tables);
        tables
            .map(|table| fill::table(table, names, field))
            .collect()
    }
}

/// The entry that counts for each name of a place: the one an earlier table of
/// KeepIf kept. The error is a store with two of one table.
fn choose(rows: Vec<Row>, place: &dyn Fn(&Row) -> usize) -> Result<Vec<Row>, usize> {
    let mut best: BTreeMap<(usize, &str), (usize, usize)> = BTreeMap::new();
    for row in &rows {
        let Some(name) = &row.name else { continue };
        let (rank, count) = best.entry((place(row), name)).or_insert((row.rank, 0));
        if row.rank < *rank {
            (*rank, *count) = (row.rank, 0);
        }
        *count += usize::from(row.rank == *rank);
    }
    let twice = |row: &&Row| {
        let name = row.name.as_deref();
        name.is_some_and(|name| best[&(place(row), name)].1 > 1)
    };
    if let Some(row) = rows.iter().find(twice) {
        return Err(row.store);
    }
    let wins: Vec<bool> = rows
        .iter()
        .map(|row| match &row.name {
            Some(name) => best[&(place(row), name.as_str())].0 == row.rank,
            None => true,
        })
        .collect();
    let rows = rows.into_iter().zip(wins);
    Ok(rows.filter_map(|(row, wins)| wins.then_some(row)).collect())
}

fn two(store: &Store) -> Stop {
    let field = store.list().map(|read| match read.name_at {
        Some(_) => format!("{}.NameAt", read.step.field),
        None => format!("{}.VariablesAt", read.step.field),
    });
    Stop::shape(
        field.unwrap_or_default(),
        "Two entries have the same key, and penv does not choose between them.",
    )
}

/// Each variable of a JSON object kept as text.
fn expand(
    of: &Interpreter,
    row: Row,
    field: &str,
    skipped: &mut Vec<String>,
) -> Fallible<Vec<Row>> {
    let object = match row.value? {
        Held::Text(text) => parse::json(text.as_bytes()),
        _ => Ok(Value::Null),
    };
    let why = match object {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err("is not a JSON object of keys"),
        Err(why) => Err(why),
    };
    let object =
        why.map_err(|why| Stop::shape(field, format!("The secret JsonVariablesIn names {why}.")))?;
    let ids = row.ids?;
    let mut out = Vec::new();
    for (name, value) in &object {
        if !of.takes(name) {
            skipped.push(printable(name));
            continue;
        }
        out.push(Row {
            store: row.store,
            name: Some(name.clone()),
            rank: row.rank,
            joint: row.joint,
            within: true,
            value: scalar(name, value, field),
            ids: Ok(ids.clone()),
        });
    }
    Ok(out)
}

/// Which table keeps an entry, and whether through one member of a longer list.
fn rank(
    tables: &Tables,
    ranked: bool,
    entry: &Value,
    field: &str,
) -> Fallible<Option<(usize, bool)>> {
    if tables.is_empty() {
        return Ok(Some((0, false)));
    }
    if ranked {
        let by_pattern = |(pointer, want): &(Pointer, Value)| {
            let Some(want) = want.as_str() else {
                return false;
            };
            let have = match pointer.one(entry) {
                Some(Value::Array(items)) => &items[..],
                Some(one) => std::slice::from_ref(one),
                None => &[],
            };
            let mut have = have.iter().filter_map(Value::as_str);
            let takes = |have: &str| have.contains('*') && have != "*" && pattern(have, want);
            !have.clone().any(|have| have == want) && have.any(takes)
        };
        let (patterns, others): (Vec<_>, Vec<_>) = tables[0].iter().cloned().partition(by_pattern);
        // An entry for another place says nothing here, whatever its pattern.
        if !patterns.is_empty() && holds(&others, entry, true, field)?.is_some() {
            return Err(Stop::shape(
                field,
                "An entry is for a pattern that this environment matches too, and penv does not choose between them.",
            ));
        }
    }
    for (rank, table) in tables.iter().enumerate() {
        if let Some(joint) = holds(table, entry, true, field)? {
            return Ok(Some((rank, joint)));
        }
    }
    Ok(None)
}

/// Whether an entry that KeepIf dropped is in this place all the same, so that
/// its name is not free here.
fn is_here(place: &[&Pointer], tables: &Tables, entry: &Value) -> Fallible<bool> {
    for table in tables {
        let place = table.iter().filter(|(at, _)| place.contains(&at));
        let place: Vec<_> = place.cloned().collect();
        if !place.is_empty() && holds(&place, entry, false, "KeepIf")?.is_some() {
            return Ok(true);
        }
    }
    Ok(place.is_empty())
}

/// `None`: it does not hold. The bool: one member of a longer list matched.
fn holds(
    table: &[(Pointer, Value)],
    entry: &Value,
    needed: bool,
    field: &str,
) -> Fallible<Option<bool>> {
    let (mut all, mut absent, mut joint) = (true, false, false);
    for (pointer, want) in table {
        match pointer.one(entry) {
            None | Some(Value::Null) => absent = true,
            Some(Value::Array(items)) => {
                if items.iter().any(|item| same(item, want)) {
                    joint |= items.len() > 1;
                } else {
                    all = false;
                }
            }
            Some(have) if std::mem::discriminant(have) == std::mem::discriminant(want) => {
                all &= same(have, want);
            }
            Some(_) => {
                return Err(Stop::shape(
                    field,
                    "A field has another type than the value it is compared with.",
                ));
            }
        }
    }
    // A field that is not there may only be passed over when nothing hangs on it.
    if absent && all && needed {
        return Err(Stop::shape(
            field,
            "An entry does not have the field KeepIf compares.",
        ));
    }
    Ok((all && !absent).then_some(joint))
}

fn same(have: &Value, want: &Value) -> bool {
    match (have, want) {
        (Value::Number(a), Value::Number(b)) => {
            a == b || whole(a).is_some() && whole(a) == whole(b)
        }
        _ => have == want,
    }
}

/// 7.0 is 7, and two large numbers that round to one float are not the same.
fn whole(number: &Number) -> Option<i128> {
    let float = |float: &f64| float.fract() == 0.0 && float.abs() < 1e38;
    let float = || number.as_f64().filter(float).map(|float| float as i128);
    number.as_i128().or_else(float)
}

/// Whether `text` matches a pattern whose `*` is any text.
fn pattern(pattern: &str, text: &str) -> bool {
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or_default();
    let last = pieces.next_back().unwrap_or_default();
    let Some(rest) = text.strip_prefix(first).and_then(|t| t.strip_suffix(last)) else {
        return false;
    };
    let mut rest = Some(rest);
    for piece in pieces {
        rest = rest
            .and_then(|text| text.split_once(piece))
            .map(|(_, rest)| rest);
    }
    rest.is_some()
}

/// The value at ValueAt, unless it is withheld or a later Read gives it.
fn held(read: &Read, withheld: &Tables, name: &str, entry: &Value, later: bool) -> Fallible<Held> {
    let field = |word: &str| format!("{}.{word}", read.step.field);
    for table in withheld {
        if holds(table, entry, false, &field("ValueWithheldIf"))?.is_some() {
            return Ok(Held::Withheld);
        }
    }
    let value = match &read.value_at {
        Some(ValueAt::Withheld) => return Ok(Held::Withheld),
        Some(ValueAt::At(pointer)) => pointer.one(entry),
        None if later => return Ok(Held::Unset),
        None => Some(entry),
    };
    let Some(value) = value else {
        return Ok(Held::Unset);
    };
    if !read.base64 {
        return scalar(name, value, &field("ValueAt"));
    }
    let decoded = match value {
        Value::Null => return Ok(Held::Unset),
        Value::String(text) => b64::decode(text).and_then(|bytes| String::from_utf8(bytes).ok()),
        _ => None,
    };
    decoded.map(Held::Text).ok_or_else(|| {
        Stop::shape(
            field("DecodeValue"),
            format!("{name} is not text in base64."),
        )
    })
}

/// Null has no value, and an object or a list is none.
fn scalar(name: &str, value: &Value, field: &str) -> Fallible<Held> {
    match value {
        // Parsing rewrites it: 1.10 would come back as 1.1.
        Value::Number(n) if !(n.is_i64() || n.is_u64()) => {
            Err(Stop::new(Kind::InvalidResponse, field).because(
                format!("{name} is a number penv cannot copy exactly."),
                "Ask the user to store it as text.",
            ))
        }
        Value::Array(_) | Value::Object(_) => Ok(Held::Nested),
        _ => Ok(fill::plain(value).map_or(Held::Unset, Held::Text)),
    }
}

/// A list's captures, which start at the entry.
fn ids(read: &Read, row: &Value) -> Fallible<Names> {
    let mut out = Names::new();
    for (name, pointer) in &read.step.capture {
        let id = pointer.one(row).filter(|id| is_id(id));
        let Some(id) = id else {
            return Err(Stop::shape(
                format!("{}.Capture", read.step.field),
                format!("An entry has no {name} where Capture points, counted from the entry."),
            ));
        };
        out.insert(name.clone(), id.clone());
    }
    Ok(out)
}

/// Captures that start at the top of the answer: exactly one match after all
/// the pages. With a `*`, KeepIf chooses among what the `*` matched.
pub(super) fn captured(step: &Step, answers: &[&Value], keep: &Tables) -> Fallible<Names> {
    let field = format!("{}.Capture", step.field);
    let mut out = Names::new();
    for (name, pointer) in &step.capture {
        let mut found = Vec::new();
        for answer in answers {
            match pointer.rows() {
                None => found.extend(pointer.one(answer).cloned()),
                Some((rows, rest)) => {
                    for row in rows.every(answer) {
                        if rank(keep, false, row, &format!("{}.KeepIf", step.field))?.is_some() {
                            found.extend(rest.one(row).cloned());
                        }
                    }
                }
            }
        }
        let [id] = found.as_slice() else {
            if found.is_empty() {
                return Err(Stop::new(Kind::NotFound, field));
            }
            return Err(Stop::shape(
                field,
                format!(
                    "More than one thing matches {name}, and penv does not choose between them."
                ),
            ));
        };
        if name != "document" && !is_id(id) {
            return Err(Stop::shape(
                field,
                format!("{name} is not text, counted from the top of the answer."),
            ));
        }
        out.insert(name.clone(), id.clone());
    }
    Ok(out)
}

pub(super) fn is_id(value: &Value) -> bool {
    fill::plain(value).is_some_and(|text| !text.is_empty())
}

/// Which names NameMatch and JsonVariablesIn keep.
struct Only {
    /// What stands before the name, cut at each `*`.
    before: Option<Vec<String>>,
    json: Option<String>,
}

enum Fit<'a> {
    /// The name without what stands before it.
    Key(&'a str),
    Json,
    Dropped,
}

impl Only {
    fn new(read: &Read, names: &Names) -> Fallible<Only> {
        let field = |word: &str| format!("{}.{word}", read.step.field);
        let before = read.name_match.as_ref().map(|name_match| {
            let pieces = name_match.before.iter();
            pieces
                .map(|piece| fill::text(piece, names, &field("NameMatch")))
                .collect::<Fallible<Vec<_>>>()
        });
        let json = read.json_in.as_ref();
        let json = json.map(|json| fill::text(json, names, &field("JsonVariablesIn")));
        Ok(Only {
            before: before.transpose()?,
            json: json.transpose()?,
        })
    }

    fn fit<'a>(&self, name: &'a str) -> Fit<'a> {
        if self.json.as_deref() == Some(name) {
            return Fit::Json;
        }
        match &self.before {
            Some(before) => cut(name, before).map_or(Fit::Dropped, Fit::Key),
            None if self.json.is_some() => Fit::Dropped,
            None => Fit::Key(name),
        }
    }
}

/// What follows the pieces, with exactly one part between each two.
fn cut<'a>(name: &'a str, before: &[String]) -> Option<&'a str> {
    let (first, more) = before.split_first()?;
    let mut rest = name.strip_prefix(first.as_str())?;
    for piece in more {
        let part = rest.find('/').filter(|at| *at > 0)?;
        rest = rest[part..].strip_prefix(piece.as_str())?;
    }
    Some(rest)
}

pub(super) fn is_identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_in_name_match_is_exactly_one_part() {
        let before = ["projects/".to_string(), "/secrets/dev_".to_string()];
        for (name, key) in [
            ("projects/1/secrets/dev_A", Some("A")),
            ("projects/1/secrets/dev_a/b", Some("a/b")),
            ("projects/1/secrets/prod_A", None),
            ("projects//secrets/dev_A", None),
            ("projects/1/2/secrets/dev_A", None),
            ("projects/secrets/dev_A", None),
            ("x/projects/1/secrets/dev_A", None),
        ] {
            assert_eq!(cut(name, &before), key, "{name}");
        }
    }

    #[test]
    fn a_pattern_is_matched_whole() {
        for (star, text, hit) in [
            ("prod*", "production", true),
            ("*tion", "production", true),
            ("p*d*n", "production", true),
            ("review/*", "production", false),
            ("pro*pro", "pro", false),
            ("*x*", "production", false),
        ] {
            assert_eq!(pattern(star, text), hit, "{star}");
        }
    }
}
