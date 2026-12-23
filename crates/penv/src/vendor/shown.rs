//! What a person and a machine read of a write: the plan before it, and each
//! key after it. No value gets this far.

use std::collections::BTreeSet;

use penv_cloud::error::printable;
use penv_providers::{Action, Outcome, Report, Setting};
use serde_json::{Value, json};

use crate::error::{CliError, Exit};

const CONFIG: &str = ".penv/config.toml";

/// A plan under penv's names, where the config gives a key another.
pub struct Shown {
    pub title: String,
    /// The place as `--to` names it.
    pub to: String,
    pub at: String,
    /// penv's name for the environment and the vendor's, where they differ.
    pub environment: Option<(String, String)>,
    pub host: String,
    pub host_from: Vec<String>,
    pub settings: Vec<Fixed>,
    pub keys: Vec<Key>,
    /// Keys only the vendor has, with its own name where they differ.
    pub stays: Vec<(String, Option<String>)>,
    /// What the vendor has there and penv does not read.
    pub other_kind: Vec<String>,
    pub from: Vec<String>,
    pub left: Vec<(String, &'static str)>,
    pub document: bool,
    pub empty: bool,
    /// The config has names that `--to` does not use.
    pub unmapped: bool,
}

pub struct Key {
    pub name: String,
    pub theirs: Option<String>,
    pub action: Action,
    pub store: Option<&'static str>,
    pub notes: Vec<&'static str>,
    pub refused: Option<&'static str>,
}

/// A setting in use.
pub struct Fixed {
    pub name: String,
    /// What forms the host, or the definition's own default. Any other value
    /// may be a secret somebody put in the wrong variable.
    pub value: Option<String>,
    pub env: String,
    pub default: bool,
}

impl Fixed {
    pub fn new(setting: &Setting, host: bool) -> Fixed {
        let seen = host || setting.default;
        Fixed {
            name: setting.name.clone(),
            value: seen.then(|| printable(&setting.value)),
            env: setting.env.clone(),
            default: setting.default,
        }
    }
}

/// `1 key`, `2 keys`.
pub fn keys(count: usize) -> String {
    match count {
        1 => "1 key".to_string(),
        _ => format!("{count} keys"),
    }
}

type Row = (String, String, String);

/// Rows whose names line up, under words that line up with every other row's.
fn rows(rows: &[Row], word: usize) -> Vec<String> {
    let name = rows.iter().map(|(_, name, _)| name.chars().count()).max();
    let name = name.unwrap_or_default();
    let line = |(what, of, rest): &Row| {
        let line = format!("  {what:<word$}  {of:<name$}  {rest}");
        line.trim_end().to_string()
    };
    rows.iter().map(line).collect()
}

impl Shown {
    /// Whether a key goes by another name there.
    pub fn renamed(&self) -> bool {
        self.keys.iter().any(|key| key.theirs.is_some())
    }

    pub fn text(&self) -> String {
        let row = |a: &str, b: &str, c: String| (a.to_string(), b.to_string(), c);
        let mut head = Vec::new();
        if let Some((ours, theirs)) = &self.environment {
            head.push(row("env", theirs, format!("for {ours} ({CONFIG})")));
        }
        if !self.host.is_empty() {
            head.push(row("host", &self.host, self.host_from.join(", ")));
        }
        for setting in &self.settings {
            let from = match setting.default {
                true => format!("default, {} is not set", setting.env),
                false => setting.env.clone(),
            };
            let value = setting.value.as_deref().unwrap_or("is set");
            head.push(row(&setting.name, value, from));
        }
        if !self.from.is_empty() {
            head.push(row("from", &self.from.join(", "), String::new()));
        }

        let mut body = Vec::new();
        for key in &self.keys {
            let mut rest = Vec::new();
            if let Some(theirs) = &key.theirs {
                rest.push(format!("as {theirs} ({CONFIG})"));
            }
            rest.extend(key.store.map(|store| format!("in {store}")));
            rest.extend(key.notes.iter().map(|note| note.to_string()));
            let word = match key.refused {
                Some(_) => "refused",
                None => key.action.word(),
            };
            body.push(row(word, &key.name, rest.join(", ")));
        }
        for (name, theirs) in &self.stays {
            let theirs = theirs.as_ref();
            let theirs = theirs.map(|theirs| format!("stays, as {theirs} ({CONFIG})"));
            body.push(row("not here", name, theirs.unwrap_or("stays".into())));
        }
        for (name, why) in &self.left {
            body.push(row("not sent", name, why.to_string()));
        }

        let words = head.iter().chain(&body).map(|row| row.0.chars().count());
        let word = words.max().unwrap_or_default().max("not here".len());
        let mut lines = vec![format!("{}  {}", self.title, self.at)];
        lines.extend(rows(&head, word));
        lines.extend(rows(&body, word));
        if self.document {
            lines.push("  one document holds every key: penv puts all of it back".into());
        }
        if !self.other_kind.is_empty() {
            let names = self.other_kind.join(", ");
            lines.push(format!("  not read, another kind: {names}"));
        }
        if self.empty {
            lines.push("  nothing is there yet: check the address".into());
        }
        if self.unmapped {
            lines.push(format!(
                "  --to is the vendor's own address, so the names in {CONFIG} are not used"
            ));
        }
        lines.join("\n")
    }

    pub fn json(&self) -> Value {
        let named = |name: &str, theirs: &Option<String>| match theirs {
            Some(theirs) => json!({ "key": name, "as": theirs }),
            None => json!({ "key": name }),
        };
        let keys = self.keys.iter().map(|key| {
            let mut one = named(&key.name, &key.theirs);
            one["action"] = json!(key.action.word());
            if let Some(store) = key.store {
                one["store"] = json!(store);
            }
            if !key.notes.is_empty() {
                one["notes"] = json!(key.notes);
            }
            if let Some(code) = key.refused {
                one["refused"] = json!(code);
            }
            one
        });
        let settings = self.settings.iter().map(|setting| {
            let mut one = json!({
                "name": setting.name,
                "variable": setting.env,
                "default": setting.default,
            });
            if let Some(value) = &setting.value {
                one["value"] = json!(value);
            }
            one
        });
        let stays = self.stays.iter().map(|(name, theirs)| named(name, theirs));
        let left = self.left.iter();
        let left = left.map(|(name, why)| json!({ "key": name, "why": why }));
        let mut plan = json!({
            "provider": self.title,
            "to": self.to,
            "address": self.at,
            "host": self.host,
            "hostFrom": self.host_from,
            "settings": settings.collect::<Vec<_>>(),
            "keys": keys.collect::<Vec<_>>(),
            "stays": stays.collect::<Vec<_>>(),
            "notSent": left.collect::<Vec<_>>(),
            "document": self.document,
        });
        if let Some((ours, theirs)) = &self.environment {
            plan["environment"] = json!({ "name": ours, "as": theirs });
        }
        if !self.other_kind.is_empty() {
            plan["otherKind"] = json!(self.other_kind);
        }
        if !self.from.is_empty() {
            plan["from"] = json!(self.from);
        }
        plan
    }
}

/// Each key's end, under penv's names.
pub fn outcomes(report: &Report, ours: &[String]) -> Value {
    let keys = report.keys.iter().zip(ours);
    let keys = keys.map(|(key, name)| {
        let mut one = json!({ "key": name, "outcome": key.outcome.word() });
        if let Some(note) = &key.note {
            one["note"] = json!(note);
        }
        one
    });
    Value::Array(keys.collect())
}

pub fn success(title: &str, report: &Report) -> Vec<String> {
    let count = |outcome| {
        report
            .keys
            .iter()
            .filter(|key| key.outcome == outcome)
            .count()
    };
    let mut lines = Vec::new();
    let mut say = |outcome, words: &str| match count(outcome) {
        0 => false,
        some => {
            lines.push(format!("{} {}{words}", outcome.word(), keys(some)));
            true
        }
    };
    let mut any = say(Outcome::Stored, ", read back and equal");
    any |= say(
        Outcome::Sent,
        &format!(": {title} does not give a secret back, so penv cannot compare it"),
    );
    any |= say(Outcome::Deleted, "");
    if !any {
        lines.push("nothing to write, so nothing was sent".to_string());
    }
    lines
}

/// Why the write is no success, and what became of every key.
pub fn failure(title: &str, stop: Option<CliError>, report: &Report, ours: &[String]) -> CliError {
    let bad = report.keys.iter().filter(|key| !key.outcome.is_good());
    let explained = bad.clone().all(|key| key.note.is_some());
    let copies = bad.clone().all(|key| key.outcome == Outcome::StillReadable);
    let mut error = stop.unwrap_or_else(|| {
        if copies {
            return CliError::new(
                "not_confirmed",
                format!("{title} took the request, and still has a readable copy."),
                format!("Check it in {title}."),
            )
            .with_exit(Exit::Error);
        }
        if explained {
            return CliError::new(
                "not_confirmed",
                format!("{title} took the request, and penv does not find every key there."),
                format!("Check it in {title} before you run the command again."),
            )
            .with_exit(Exit::Error);
        }
        CliError::new(
            "not_stored",
            format!("{title} took the request, and does not hold what was sent."),
            format!("Check it in {title}, then run the command again."),
        )
        .with_exit(Exit::Error)
    });
    let status = report.fault.as_ref().and_then(|fault| fault.status);
    let answered = status.is_some_and(|status| (400..500).contains(&status));
    let names = |is: &dyn Fn(usize) -> bool| {
        let names = ours.iter().enumerate().filter(|(i, _)| is(*i));
        let names: Vec<&str> = names.map(|(_, name)| name.as_str()).collect();
        names.join(", ")
    };
    let refused = |i: usize| {
        let key = &report.keys[i];
        key.refused && answered && !key.outcome.is_good() && key.outcome != Outcome::Unknown
    };
    let is = |outcome| names(&|i| report.keys[i].outcome == outcome && !refused(i));
    // With nothing sent, the fault has said it all.
    if report
        .keys
        .iter()
        .any(|key| key.outcome != Outcome::NotSent)
    {
        for (word, names) in [
            ("Stored", is(Outcome::Stored)),
            ("Sent", is(Outcome::Sent)),
            ("Deleted", is(Outcome::Deleted)),
            ("Refused", names(&refused)),
            ("Not stored", is(Outcome::NotStored)),
            ("Not deleted", is(Outcome::NotDeleted)),
            ("Changed, but not to your value:", is(Outcome::Changed)),
            ("Still readable in variables:", is(Outcome::StillReadable)),
            ("Stored under another name:", is(Outcome::Renamed)),
            ("Unknown", is(Outcome::Unknown)),
            ("Not sent", is(Outcome::NotSent)),
        ] {
            if !names.is_empty() {
                error.message.push_str(&format!(" {word} {names}."));
            }
        }
    }
    for note in bad
        .clone()
        .filter_map(|key| key.note.as_ref())
        .collect::<BTreeSet<_>>()
    {
        let of = names(&|i| report.keys[i].note.as_ref() == Some(note));
        error.message.push_str(&format!(" {of}: {note}."));
    }
    let unsaid =
        |i: usize| report.keys[i].outcome == Outcome::Unknown && report.keys[i].note.is_none();
    let unknown = names(&unsaid);
    if !unknown.is_empty() {
        let said = format!(
            "{title} did not say what became of {unknown}. Check there, then run the command again."
        );
        // What a refused key needs is said first.
        error.fix = match (0..ours.len()).any(refused) {
            true => format!("{} {said}", error.fix),
            false => said,
        };
    }
    let renamed = is(Outcome::Renamed);
    if !renamed.is_empty() {
        error.fix = format!("Give {renamed} the name {title} uses, in the schema or in {CONFIG}.");
    }
    let readable = is(Outcome::StillReadable);
    if !readable.is_empty() {
        error.fix = format!("Delete the variable {readable} in {title}, and rotate its value.");
    }
    if report.pending {
        error.message.push_str(&format!(
            " A new version may remain in {title}, beside the current one."
        ));
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use penv_providers::{Done, Fault, Kind};

    fn shown() -> Shown {
        let key = |name: &str, theirs: Option<&str>, action| Key {
            name: name.to_string(),
            theirs: theirs.map(str::to_string),
            action,
            store: None,
            notes: Vec::new(),
            refused: None,
        };
        Shown {
            title: "HashiCorp Vault".into(),
            to: "vault:secret/api/production".into(),
            at: "secret/api/production".into(),
            environment: None,
            host: "vault.acme.test".into(),
            host_from: vec!["VAULT_ADDR".into()],
            settings: Vec::new(),
            keys: vec![
                key("STRIPE_KEY", Some("BILLING_STRIPE_KEY"), Action::New),
                key("DATABASE_URL", None, Action::Replace),
            ],
            stays: vec![("OTHER_TEAM".into(), None)],
            other_kind: Vec::new(),
            from: Vec::new(),
            left: Vec::new(),
            document: false,
            empty: false,
            unmapped: false,
        }
    }

    #[test]
    fn the_plan_is_the_screen_the_design_shows() {
        assert_eq!(
            shown().text(),
            "HashiCorp Vault  secret/api/production\n\
             \x20 host      vault.acme.test  VAULT_ADDR\n\
             \x20 new       STRIPE_KEY    as BILLING_STRIPE_KEY (.penv/config.toml)\n\
             \x20 replace   DATABASE_URL\n\
             \x20 not here  OTHER_TEAM    stays"
        );
        assert_eq!(
            shown().json()["keys"][0],
            json!({ "key": "STRIPE_KEY", "as": "BILLING_STRIPE_KEY", "action": "new" })
        );
    }

    fn report(keys: &[(Outcome, bool)], fault: Option<(Kind, Option<u16>)>) -> Report {
        let keys = keys.iter().map(|(outcome, refused)| Done {
            name: "vendor-name".into(),
            outcome: *outcome,
            refused: *refused,
            note: None,
        });
        Report {
            keys: keys.collect(),
            fault: fault.map(|(kind, status)| Fault {
                kind,
                status,
                field: None,
                words: None,
            }),
            pending: false,
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_partial_write_says_what_became_of_each_key() {
        let report = report(
            &[
                (Outcome::Sent, false),
                (Outcome::NotStored, true),
                (Outcome::NotSent, false),
            ],
            Some((Kind::RateLimited, Some(429))),
        );
        let stop = CliError::new(
            "rate_limited",
            "GitHub Actions is limiting requests (429).",
            "Wait.",
        );
        let ours = names(&["API_KEY", "DATABASE_URL", "STRIPE_KEY"]);
        let error = failure("GitHub Actions", Some(stop), &report, &ours);
        assert_eq!(
            error.message,
            "GitHub Actions is limiting requests (429). Sent API_KEY. Refused DATABASE_URL. Not sent STRIPE_KEY."
        );
        assert_eq!(error.fix, "Wait.");
    }

    #[test]
    fn no_answer_is_unknown_and_never_refused() {
        let report = report(&[(Outcome::Unknown, true)], Some((Kind::Offline, None)));
        let stop = CliError::new("offline", "Doppler could not be reached.", "Check.");
        let error = failure("Doppler", Some(stop), &report, &names(&["API_KEY"]));
        assert_eq!(
            error.message,
            "Doppler could not be reached. Unknown API_KEY."
        );
        assert!(error.fix.contains("Check there"), "{}", error.fix);
    }

    #[test]
    fn a_yes_that_is_not_visible_yet_is_no_failure_to_store() {
        let mut lags = report(&[(Outcome::Stored, false), (Outcome::Unknown, false)], None);
        let note = "accepted by Doppler, not visible yet: check there before running again";
        lags.keys[1].note = Some(note.into());
        let ours = names(&["A", "API_KEY"]);
        let error = failure("Doppler", None, &lags, &ours);
        assert_eq!(error.code, "not_confirmed");
        assert_eq!(
            error.message,
            format!(
                "Doppler took the request, and penv does not find every key there. Stored A. Unknown API_KEY. API_KEY: {note}."
            )
        );
        assert_eq!(outcomes(&lags, &ours)[1]["note"], note);
        assert!(!error.fix.contains("did not say"), "{}", error.fix);
    }

    #[test]
    fn a_name_kept_in_capitals_is_said_with_the_way_out() {
        let mut capitals = report(&[(Outcome::Renamed, false)], None);
        capitals.keys[0].note = Some("GitHub Actions keeps it as DB_URL".into());
        let error = failure("GitHub Actions", None, &capitals, &names(&["db_url"]));
        let says = "Stored under another name: db_url. db_url: GitHub Actions keeps it as DB_URL.";
        assert!(error.message.ends_with(says), "{}", error.message);
        assert!(error.fix.contains("Give db_url the name"), "{}", error.fix);
    }
}
