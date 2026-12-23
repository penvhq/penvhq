//! `plan` and `apply`: sends what a plan says, once, and then looks.

use std::collections::BTreeSet;

use penv_cloud::b64;
use penv_cloud::error::printable;
use serde_json::Value;

use super::plan::{Change, Note, Plan, Planned, applies, decide, own};
use super::read::{Tables, captured};
use super::send::{Page, not_read};
use super::setup::Session;
use super::{
    Entry, Fallible, Found, Held, Interpreter, Names, Standing, Stop, StoreFound, parse, seal,
};
use crate::provider::{Ask, Fault, Kind, MAX_BODY, Response, Words};
use crate::spec::{Call, OnlyIf, Runs, Step, Store, Write};
use crate::template::Slot;

/// How many variables one request may hold.
const MOST: usize = 100;

/// What became of one key, as far as penv could see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The plan had nothing to send for it.
    Unchanged,
    /// Read back, and equal.
    Stored,
    /// The vendor took it, and never gives it back to compare.
    Sent,
    /// Read back, and gone.
    Deleted,
    /// The old value is there, or none and the vendor did not take yours.
    NotStored,
    NotDeleted,
    /// Neither the old value nor yours.
    Changed,
    /// The secret is there, and so is the readable copy it was moved from.
    StillReadable,
    /// The value is there under a name that differs in upper and lower case, so
    /// nothing that reads the key finds it.
    Renamed,
    /// It may be there: the vendor did not say, or took it and does not show it.
    Unknown,
    /// penv stopped before it.
    NotSent,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Outcome::Unchanged => "unchanged",
            Outcome::Stored => "stored",
            Outcome::Sent => "sent",
            Outcome::Deleted => "deleted",
            Outcome::NotStored => "not stored",
            Outcome::NotDeleted => "not deleted",
            Outcome::Changed => "changed, but not to your value",
            Outcome::StillReadable => "still readable in variables",
            Outcome::Renamed => "stored under another name",
            Outcome::Unknown => "unknown",
            Outcome::NotSent => "not sent",
        }
    }

    pub fn is_good(self) -> bool {
        matches!(
            self,
            Outcome::Unchanged | Outcome::Stored | Outcome::Sent | Outcome::Deleted
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub name: String,
    pub outcome: Outcome,
    /// The vendor did not take a request that held this key.
    pub refused: bool,
    /// What the outcome's word leaves out, for a person to act on.
    pub note: Option<String>,
}

/// What `apply` did. It holds no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// One for each key of the plan, in its order.
    pub keys: Vec<Done>,
    /// Why the writing stopped, or why it could not be checked.
    pub fault: Option<Fault>,
    /// A new version was stored and may still be there, beside the current one.
    pub pending: bool,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.fault.is_none() && self.keys.iter().all(|key| key.outcome.is_good())
    }

    pub fn exit(&self) -> u8 {
        match &self.fault {
            Some(fault) => fault.kind.exit(),
            None => u8::from(!self.ok()),
        }
    }
}

/// What the vendor said to the requests that held a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Tried {
    #[default]
    No,
    /// What comes before it was refused, so no request held the key.
    Blocked,
    Accepted,
    Refused,
    /// The vendor answered, and not with a plain yes to all of it.
    Partly,
    /// No answer, or none that says.
    Unsure,
}

#[derive(Debug, Default)]
pub(super) struct Sent {
    /// By the plan's order: the write, and what is taken out.
    pub sets: Vec<Tried>,
    pub drops: Vec<Tried>,
    pub pending: bool,
}

/// What the writing alone did, for a case that records nothing else.
pub(crate) struct Rehearsal {
    pub plan: Plan,
    pub accepted: Vec<String>,
    pub refused: Vec<String>,
    pub fault: Option<Fault>,
    pub pending: bool,
}

impl Interpreter {
    /// Reads, and decides what each change means. Nothing is written. A key that
    /// may not be written is in the plan, with the reason.
    pub fn plan(&self, ask: &Ask, changes: &[Change]) -> Result<Plan, Fault> {
        let mut stores = self.spec.stores_of(self.name.as_deref()).peekable();
        if stores.peek().is_some() && stores.all(|(_, store)| store.writes.is_empty()) {
            let title = &self.spec.title;
            return Err(Fault {
                kind: Kind::Invalid,
                status: None,
                field: None,
                words: Some(Box::new(Words {
                    code: "read_only",
                    message: format!("penv reads {title} and does not write to it."),
                    fix: "Change the value in the vendor's own app.".into(),
                })),
            });
        }
        let found = self.found(ask, true)?;
        Ok(Plan::new(self, at(ask), found, changes))
    }

    /// Checks that nothing moved since the plan, writes, and reads back. No
    /// request that writes is sent twice, except a document that somebody else
    /// changed elsewhere, once.
    pub fn apply(&self, ask: &Ask, plan: &Plan) -> Report {
        let mut sent = Sent::new(plan);
        let result = self.send(ask, plan, &mut sent);
        let mut fault = result.err();
        let after = if sent.any() {
            match self.found(ask, true) {
                Ok(found) => Some(found.stores),
                Err(why) => {
                    fault = fault.or(Some(why));
                    None
                }
            }
        } else {
            None
        };
        let keys = plan.keys.iter().enumerate().map(|(i, key)| {
            let outcome = self.outcome(key, sent.sets[i], sent.drops[i], after.as_deref());
            Done {
                name: key.name.clone(),
                outcome,
                refused: sent.refused(i),
                note: self.note(key, outcome, sent.sets[i], after.as_deref()),
            }
        });
        Report {
            keys: keys.collect(),
            fault,
            pending: sent.pending,
        }
    }

    /// The writing without a read before or after it, over what a case says is there.
    pub(crate) fn rehearse(
        &self,
        ask: &Ask,
        changes: &[Change],
        found: impl FnOnce(&Names) -> Vec<StoreFound>,
    ) -> Result<Rehearsal, Fault> {
        let session = self.session(ask).map_err(|stop| self.fault(stop, ask.at))?;
        let found = Found {
            stores: found(&session.names),
        };
        let plan = Plan::new(self, at(ask), found, changes);
        let mut sent = Sent::new(&plan);
        let refused = self.refusal(ask, &plan);
        let result = match refused {
            Some(fault) => Err(fault),
            None => (session.put_in(&plan, &plan.found, &mut sent))
                .and_then(|()| session.take_out(&plan, &plan.found, &mut sent))
                .map_err(|stop| self.fault_of(stop, ask.at, "write")),
        };
        let names = |is: &dyn Fn(usize) -> bool| {
            let keys = plan.keys.iter().enumerate();
            let keys = keys.filter(|(i, _)| is(*i));
            keys.map(|(_, key)| key.name.clone()).collect::<Vec<_>>()
        };
        Ok(Rehearsal {
            accepted: names(&|i| sent.accepted(i)),
            refused: names(&|i| sent.refused(i) || plan.keys[i].refused.is_some()),
            fault: result.err(),
            pending: sent.pending,
            plan,
        })
    }

    /// Why a plan cannot be sent at all.
    fn refusal(&self, ask: &Ask, plan: &Plan) -> Option<Fault> {
        let words = if plan.at != at(ask) {
            Words {
                code: "invalid_provider_input",
                message: "This plan was made for another address.".into(),
                fix: "Make a new plan.".into(),
            }
        } else {
            plan.refused().find_map(|key| key.refused.clone())?
        };
        Some(Fault {
            kind: Kind::Invalid,
            status: None,
            field: None,
            words: Some(Box::new(words)),
        })
    }

    fn send(&self, ask: &Ask, plan: &Plan, sent: &mut Sent) -> Result<(), Fault> {
        if let Some(fault) = self.refusal(ask, plan) {
            return Err(fault);
        }
        if plan.writes().next().is_none() {
            return Ok(());
        }
        let session = self.session(ask).map_err(|stop| self.fault(stop, ask.at))?;
        // A document is checked by the GET that its own write starts with.
        let fresh = if plan.writes().all(|key| key.document) {
            None
        } else {
            let fresh = session.find(true);
            Some(fresh.map_err(|stop| self.fault(stop, ask.at))?)
        };
        let mut write = || {
            if let Some(fresh) = &fresh {
                let now = decide(self, fresh, &plan.changes);
                let pairs = plan.keys.iter().zip(&now);
                let mut moved = pairs.filter(|(key, now)| !key.document && key != now);
                if let Some((key, _)) = moved.next() {
                    return Err(self.conflict(&key.name, "Nothing was sent.", "Write.0"));
                }
            }
            let found = fresh.as_deref().unwrap_or(&plan.found);
            session.put_in(plan, found, sent)?;
            self.arrived(ask, plan)?;
            session.take_out(plan, found, sent)
        };
        write().map_err(|stop| self.fault_of(stop, ask.at, "write"))
    }

    /// Whether each secret that is moved is listed, so that its readable copy may
    /// go. A vendor's yes is not enough: the copy may be the only one.
    fn arrived(&self, ask: &Ask, plan: &Plan) -> Fallible<()> {
        let moves = plan.writes().filter(|key| !key.drops.is_empty());
        let moves: Vec<_> = moves.filter_map(|key| Some((key, key.to?))).collect();
        if moves.is_empty() {
            return Ok(());
        }
        let now = self.session(ask)?.find(true)?;
        let there = |(key, to): &(&Planned, usize)| {
            let entry = now[*to].entry(&key.name);
            let entry = entry.filter(|entry| entry.standing == Standing::Own);
            entry.is_some_and(|entry| match &entry.value {
                Held::Text(text) => key.value.as_ref() == Some(text),
                Held::Unset => key.value.as_deref() == Some(""),
                Held::Withheld => true,
                Held::Nested => false,
            })
        };
        let Some((key, to)) = moves.iter().find(|moved| !there(moved)) else {
            return Ok(());
        };
        let title = &self.spec.title;
        let write = &self.spec.stores[now[*to].store].writes[0].step.field;
        Err(
            Stop::new(Kind::InvalidResponse, format!("{write}.Request")).because(
                format!(
                    "{title} does not show the new {} among its secrets, so the readable copy was not deleted.",
                    key.name
                ),
                format!("Check it in {title}, then run the command again."),
            ),
        )
    }

    pub(super) fn conflict(&self, name: &str, so: &str, field: &str) -> Stop {
        Stop::new(Kind::Conflict, field).because(
            format!(
                "{name} changed in {} after this plan was made. {so}",
                self.spec.title
            ),
            "Run the command again.",
        )
    }

    /// What the read after the write says about one key.
    fn outcome(
        &self,
        key: &Planned,
        set: Tried,
        dropped: Tried,
        after: Option<&[StoreFound]>,
    ) -> Outcome {
        if !key.action.sends() {
            return if key.refused.is_some() {
                Outcome::NotSent
            } else {
                Outcome::Unchanged
            };
        }
        if !set.sent() && !dropped.sent() {
            return Outcome::NotSent;
        }
        let still = |after: &[StoreFound]| {
            let mut drops = key.drops.iter();
            drops.any(|at| {
                let entry = after[*at].entry(&key.name);
                entry.is_some_and(|entry| entry.standing == Standing::Own)
            })
        };
        let (Some(to), Some(value)) = (key.to, key.value.as_deref()) else {
            return match after {
                None if dropped == Tried::Refused => Outcome::NotDeleted,
                None => Outcome::Unknown,
                Some(after) if still(after) => Outcome::NotDeleted,
                Some(_) => Outcome::Deleted,
            };
        };
        let stays = key.notes.contains(&Note::CopyStays);
        let Some(after) = after else {
            return match set {
                Tried::Refused => Outcome::NotStored,
                Tried::Accepted if stays || dropped == Tried::Refused => Outcome::StillReadable,
                Tried::Accepted if !key.read_back && key.drops.is_empty() => Outcome::Sent,
                _ => Outcome::Unknown,
            };
        };
        let before = key.held.iter().find(|(at, _)| *at == to).map(|(_, h)| h);
        let own = |entry: &&Entry| entry.standing == Standing::Own;
        let exact = after[to].entry(&key.name).filter(own);
        let now = exact.or_else(|| twin(&after[to], &key.name));
        let outcome = match now.map(|entry| &entry.value) {
            Some(Held::Text(text)) if text == value => Outcome::Stored,
            Some(Held::Unset) if value.is_empty() => Outcome::Stored,
            Some(Held::Withheld) => match set {
                Tried::Accepted => Outcome::Sent,
                Tried::Unsure if before.is_none() => Outcome::Sent,
                Tried::Unsure | Tried::Partly => Outcome::Unknown,
                _ => Outcome::NotStored,
            },
            // A list may lag, and some give a restricted secret as null.
            None | Some(Held::Unset) if matches!(set, Tried::Accepted | Tried::Unsure) => {
                Outcome::Unknown
            }
            now if now == before => Outcome::NotStored,
            Some(Held::Unset) if before.is_none() => Outcome::NotStored,
            _ => Outcome::Changed,
        };
        // In one place the readable copy is another store's entry of the name.
        let copy = key.held.iter().any(|(at, _)| {
            *at != to && after[*at].entry(&key.name).is_some_and(|entry| own(&entry))
        });
        match outcome {
            good if good.is_good() && exact.is_none() => Outcome::Renamed,
            good if good.is_good() && copy => Outcome::StillReadable,
            outcome => outcome,
        }
    }

    fn note(
        &self,
        key: &Planned,
        outcome: Outcome,
        set: Tried,
        after: Option<&[StoreFound]>,
    ) -> Option<String> {
        let title = &self.spec.title;
        if outcome == Outcome::StillReadable && key.notes.contains(&Note::CopyStays) {
            return Some(format!(
                "{title} had this secret before and never shows its value. penv cannot see that yours arrived, so it did not delete the readable copy"
            ));
        }
        let after = &after?[key.to?];
        match outcome {
            Outcome::Unknown if set == Tried::Accepted => Some(format!(
                "accepted by {title}, not visible yet: check there before running again"
            )),
            Outcome::Renamed => {
                let theirs = printable(&twin(after, &key.name)?.name);
                Some(format!("{title} keeps it as {theirs}"))
            }
            _ => None,
        }
    }
}

/// This place's own entry whose name differs only in upper and lower case.
fn twin<'f>(found: &'f StoreFound, name: &str) -> Option<&'f Entry> {
    let mut own = (found.entries.iter()).filter(|entry| entry.standing == Standing::Own);
    own.find(|entry| entry.name != name && entry.name.eq_ignore_ascii_case(name))
}

fn at(ask: &Ask) -> (penv_cloud::Address, String) {
    (ask.at.clone(), ask.environment.to_string())
}

impl Tried {
    /// What an answer that is no yes says of the keys in the request.
    pub(super) fn of(stop: &Stop) -> Tried {
        match (stop.kind, stop.status) {
            // Never left this machine.
            (Kind::Invalid | Kind::NoCredential, None) => Tried::No,
            (_, Some(400..500)) => Tried::Refused,
            (Kind::Offline, _) | (_, Some(201..300 | 500..)) => Tried::Unsure,
            // An error in a good answer, or not what the next step needs.
            _ => Tried::Partly,
        }
    }

    fn sent(self) -> bool {
        !matches!(self, Tried::No | Tried::Blocked)
    }

    /// What `stop` adds for a key that had come this far.
    fn then(self, stop: &Stop) -> Tried {
        match (self, Tried::of(stop)) {
            (Tried::No, now) => now,
            (_, Tried::Refused) => Tried::Partly,
            (before, Tried::No) => before,
            (_, now) => now,
        }
    }

    fn bad(self) -> bool {
        !matches!(self, Tried::No | Tried::Accepted)
    }
}

impl Sent {
    fn new(plan: &Plan) -> Sent {
        Sent {
            sets: vec![Tried::No; plan.keys.len()],
            drops: vec![Tried::No; plan.keys.len()],
            pending: false,
        }
    }

    fn any(&self) -> bool {
        self.sets.iter().chain(&self.drops).any(|t| t.sent())
    }

    fn accepted(&self, i: usize) -> bool {
        let both = [self.sets[i], self.drops[i]];
        both.contains(&Tried::Accepted) && !self.refused(i)
    }

    fn refused(&self, i: usize) -> bool {
        self.sets[i].bad() || self.drops[i].bad()
    }
}

/// A step that a key may take part in.
struct Job<'a> {
    step: &'a Step,
    only_if: Option<OnlyIf>,
    sealed: bool,
}

impl<'a> From<&'a Write> for Job<'a> {
    fn from(write: &'a Write) -> Job<'a> {
        Job {
            step: &write.step,
            only_if: write.only_if,
            sealed: write.sealed,
        }
    }
}

/// A step that did not go through, and the keys it was for.
struct Failed {
    stop: Box<Stop>,
    held: Vec<usize>,
    /// The request with the keys left, whatever came back.
    sent: bool,
}

impl Failed {
    fn before(stop: Stop, held: Vec<usize>) -> Failed {
        Failed {
            stop: Box::new(stop),
            held,
            sent: false,
        }
    }

    fn sent(stop: Stop, held: Vec<usize>) -> Failed {
        Failed {
            stop: Box::new(stop),
            held,
            sent: true,
        }
    }
}

/// One variable on its way through the steps of a store.
struct Key<'a> {
    /// Its place in the plan.
    at: usize,
    names: Names,
    value: Option<&'a str>,
    exists: bool,
    /// How many requests are to name it, and how many good ones have.
    steps: usize,
    done: usize,
}

impl Session<'_> {
    /// Every value goes before anything is taken out: a move that stops in the
    /// middle leaves the value in two places, never in none.
    fn put_in(&self, plan: &Plan, found: &[StoreFound], sent: &mut Sent) -> Fallible<()> {
        let active = || active(plan);
        let store = |at: usize| &self.of.spec.stores[found[at].store];
        for (at, here) in found.iter().enumerate() {
            let sets: Vec<_> = active().filter(|(_, key)| key.to == Some(at)).collect();
            if store(at).is_document() {
                let gone = active().filter(|(_, k)| k.to.is_none() && k.drops.contains(&at));
                self.document(store(at), at, here, &sets, &gone.collect::<Vec<_>>(), sent)?;
            } else {
                let jobs: Vec<Job> = store(at).writes.iter().map(Job::from).collect();
                let keys = self.keys(found, at, &sets, &jobs);
                self.steps(store(at), here, &jobs, keys, &mut sent.sets)?;
            }
        }
        Ok(())
    }

    fn take_out(&self, plan: &Plan, found: &[StoreFound], sent: &mut Sent) -> Fallible<()> {
        let active = || active(plan);
        let store = |at: usize| &self.of.spec.stores[found[at].store];
        for (at, here) in found.iter().enumerate() {
            let gone = active().filter(|(_, key)| key.drops.contains(&at));
            if store(at).is_document() {
                let gone: Vec<_> = gone.filter(|(_, key)| key.to.is_some()).collect();
                self.document(store(at), at, here, &[], &gone, sent)?;
                continue;
            }
            let jobs = store(at).unsets.iter().map(|step| Job {
                step,
                only_if: None,
                sealed: false,
            });
            let jobs: Vec<Job> = jobs.collect();
            let mut keys = self.keys(found, at, &gone.collect::<Vec<_>>(), &jobs);
            for key in &mut keys {
                key.value = None;
            }
            self.steps(store(at), here, &jobs, keys, &mut sent.drops)?;
        }
        Ok(())
    }

    fn keys<'p>(
        &self,
        found: &[StoreFound],
        at: usize,
        planned: &[(usize, &'p Planned)],
        jobs: &[Job],
    ) -> Vec<Key<'p>> {
        let one = |(i, key): &(usize, &'p Planned)| {
            let entry = own(&self.of.spec, found, at, &key.name);
            let mut names = entry.map(|entry| entry.ids.clone()).unwrap_or_default();
            names.insert("name".into(), key.name.clone().into());
            let exists = entry.is_some();
            let steps = jobs
                .iter()
                .filter(|job| job.step.runs != Runs::Once && applies(job.only_if, exists));
            Key {
                at: *i,
                names,
                value: key.value.as_deref(),
                exists,
                steps: steps.count(),
                done: 0,
            }
        };
        planned.iter().map(one).collect()
    }

    /// The steps in the file's order. Ones next to each other that run for each
    /// variable all run for one, then for the next.
    fn steps(
        &self,
        store: &Store,
        found: &StoreFound,
        jobs: &[Job],
        mut keys: Vec<Key>,
        tried: &mut [Tried],
    ) -> Fallible<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut names = found.names.clone();
        let mut at = 0;
        while let Some(job) = jobs.get(at) {
            let next = jobs[at..]
                .iter()
                .position(|job| job.step.runs != Runs::PerVariable)
                .map_or(jobs.len(), |more| at + more.max(1));
            let run = match job.step.runs {
                Runs::Once => {
                    let any = keys.iter().any(|key| applies(job.only_if, key.exists));
                    let once = any.then(|| self.once(job.step, &mut names));
                    // Every key that no request held yet waits for this one.
                    let waits = keys.iter().filter(|key| key.done == 0).map(|key| key.at);
                    once.transpose()
                        .map(drop)
                        .map_err(|stop| Failed::before(stop, waits.collect()))
                }
                Runs::Repeats => self.together(store, job, &names, &mut keys),
                Runs::PerVariable => self.in_turn(store, &jobs[at..next], &names, &mut keys),
            };
            // A step for all of them is still to come, so no key is done yet.
            let later = |from: usize| jobs[from..].iter().any(|j| j.step.runs == Runs::Once);
            let unfinished = later(at + usize::from(run.is_ok()));
            for key in &keys {
                tried[key.at] = match (key.done, key.done == key.steps) {
                    (0, _) => Tried::No,
                    (_, true) if !unfinished => Tried::Accepted,
                    _ => Tried::Partly,
                };
            }
            if let Err(failed) = run {
                for at in failed.held {
                    tried[at] = match (failed.sent, tried[at]) {
                        (true, before) => before.then(&failed.stop),
                        (false, Tried::No) => Tried::Blocked,
                        // A step before this one went through.
                        (false, before) => before,
                    };
                }
                // The step for all of them may have gone through as well.
                if job.step.runs == Runs::Once && Tried::of(&failed.stop) == Tried::Unsure {
                    let begun = keys.iter().filter(|key| key.done > 0);
                    begun.for_each(|key| tried[key.at] = Tried::Unsure);
                }
                return Err(*failed.stop);
            }
            at = next;
        }
        Ok(())
    }

    /// One request for many variables.
    fn together(
        &self,
        store: &Store,
        job: &Job,
        names: &Names,
        keys: &mut [Key],
    ) -> Result<(), Failed> {
        let mut mine: Vec<&mut Key> = keys
            .iter_mut()
            .filter(|key| applies(job.only_if, key.exists))
            .collect();
        let each = store.each();
        for some in mine.chunks_mut(MOST) {
            let held = || some.iter().map(|key| key.at).collect();
            let rows = || {
                let names = self.fresh(names)?;
                let rows = some.iter().map(|key| self.row(store, job, &names, key));
                Ok((rows.collect::<Fallible<Vec<Names>>>()?, names))
            };
            let (rows, names) = rows().map_err(|stop| Failed::before(stop, held()))?;
            self.put(job.step, &names, Some((&rows, &each)), false)
                .map_err(|stop| Failed::sent(stop, held()))?;
            some.iter_mut().for_each(|key| key.done += 1);
        }
        Ok(())
    }

    /// Every step for one variable, then for the next.
    fn in_turn(
        &self,
        store: &Store,
        jobs: &[Job],
        names: &Names,
        keys: &mut [Key],
    ) -> Result<(), Failed> {
        for key in keys {
            let before = |stop| Failed::before(stop, vec![key.at]);
            let mut names = self.fresh(names).map_err(before)?;
            for job in jobs.iter().filter(|job| applies(job.only_if, key.exists)) {
                let row = self.row(store, job, &names, key).map_err(before)?;
                let answer = self.put(job.step, &row, None, false);
                let caught = answer.and_then(|answer| self.caught(job.step, &answer, &names));
                names.extend(caught.map_err(|stop| Failed::sent(stop, vec![key.at]))?);
                key.done += 1;
            }
        }
        Ok(())
    }

    /// The names of one variable in one step, its value as the vendor takes it.
    fn row(&self, store: &Store, job: &Job, names: &Names, key: &Key) -> Fallible<Names> {
        let mut row = names.clone();
        row.extend(key.names.clone());
        let Some(value) = key.value else {
            return Ok(row);
        };
        let mut value = value.to_string();
        if store.is_base64() && !filters(job.step, "value") {
            value = b64::encode(value.as_bytes());
        }
        if job.sealed {
            let public = names.get("public_key").and_then(Value::as_str);
            value = public.and_then(|key| seal::seal(key, &value)).ok_or_else(|| {
                Stop::shape(
                    format!("{}.EncryptWith", job.step.field),
                    "The public key is not 32 bytes in base64, so nothing can be encrypted to it.",
                )
            })?;
        }
        row.insert("value".into(), value.into());
        Ok(row)
    }

    /// A step that belongs to no variable, and what it captures.
    pub(super) fn once(&self, step: &Step, names: &mut Names) -> Fallible<()> {
        let fresh = self.fresh(names)?;
        let caught = if step.next.is_some() {
            self.capture(step, &fresh)?
        } else {
            let answer = self.put(step, &fresh, None, false)?;
            self.caught(step, &answer, &fresh)?
        };
        names.extend(caught);
        Ok(())
    }

    fn caught(&self, step: &Step, answer: &Value, names: &Names) -> Fallible<Names> {
        if step.capture.is_empty() {
            return Ok(Names::new());
        }
        let keep: Tables = self.keep(step, names)?;
        captured(step, &[answer], &keep)
    }

    /// `names` with an id no other attempt has.
    pub(super) fn fresh(&self, names: &Names) -> Fallible<Names> {
        let id = self.of.request_id.clone().or_else(seal::request_id);
        let id = id.ok_or_else(|| {
            Stop::new(Kind::Invalid, "request_id").because(
                "This machine gives penv no random bytes.",
                "Try again on another machine.",
            )
        })?;
        let mut names = names.clone();
        names.insert("request_id".into(), id.into());
        Ok(names)
    }

    /// One request that may change something. It is never sent again.
    pub(super) fn put(
        &self,
        step: &Step,
        names: &Names,
        rows: Option<(&[Names], &BTreeSet<String>)>,
        document: bool,
    ) -> Fallible<Value> {
        let field = format!("{}.Request", step.field);
        let Call::Http(http) = &step.call else {
            return Err(Stop::new(Kind::Invalid, field)
                .because("A program may not write.", "Use a provider with Request."));
        };
        let request = self.request_for(step, http, names, &Page::First, rows)?;
        let response = self.exchange(&request, &field)?;
        let answer = self.taken(step, &response, &field, document)?;
        self.checked(step, &answer)?;
        Ok(answer)
    }

    /// The answer of a write that went through. Many say nothing but a status.
    fn taken(
        &self,
        step: &Step,
        response: &Response,
        field: &str,
        document: bool,
    ) -> Fallible<Value> {
        let title = &self.of.spec.title;
        let status = response.status;
        let good = [200, 201, 204].contains(&status) && (status == 200 || !document);
        if !good && (200..300).contains(&status) {
            let message = if document {
                format!(
                    "{title} answered {status} to a write of the whole document, and only 200 says it was checked. Something may have been stored."
                )
            } else {
                format!("{title} answered {status}, which does not say that the change is made.")
            };
            return Err(Stop::shape(field, message).status(status));
        }
        if !good || response.body.len() > MAX_BODY {
            return self.accept(response, field);
        }
        let read = !step.capture.is_empty() || !step.fail_if_found.is_empty();
        match parse::json(&response.body) {
            Ok(answer) => Ok(answer),
            Err(_) if response.body.is_empty() || !read => Ok(Value::Null),
            Err(why) => Err(not_read(why, field).status(status)),
        }
    }
}

fn active(plan: &Plan) -> impl Iterator<Item = (usize, &Planned)> {
    let keys = plan.keys.iter().enumerate();
    keys.filter(|(_, key)| key.action.sends())
}

/// Whether the file says itself how `name` is written, with a filter.
fn filters(step: &Step, name: &str) -> bool {
    let texts = step.strings();
    let mut slots = texts.iter().flat_map(|(_, text)| text.slots());
    slots.any(|slot: Slot| slot.name == name && slot.filter.is_some())
}
