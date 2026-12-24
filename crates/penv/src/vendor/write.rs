//! `penv set`, `unset` and `push` to a vendor: plan, consent, write, and what
//! became of each key. An agent is stopped at the consent, whatever it passed.

use std::io::IsTerminal;
use std::path::Path;

use penv_cloud::api::Address;
use penv_cloud::error::printable;
use penv_cloud::{Clock, SystemClock};
use penv_providers::{Action, Ask, Change, Outcome, Plan, Target};
use penv_schema::Schema;
use serde_json::{Map, Value, json};

use super::Vendor;
use super::shown::{self, Shown};
use crate::agent::{in_ci, is_agent};
use crate::commands::cloud::{address, trust};
use crate::commands::interactive;
use crate::env::Env;
use crate::error::{CliError, Exit};
use crate::output::Output;
use crate::providers::{Choice, choose};

/// Stands for the value an agent did not give: its plan is all it gets.
const NO_VALUE: &str = "(penv was given no value)";

/// The flags that only a vendor's write takes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Flags<'a> {
    pub to: Option<&'a str>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Set,
    Unset,
    Push,
}

/// One command that writes, as far as it is known before anything is asked.
pub struct Order<'a> {
    pub verb: Verb,
    /// The key of a set or an unset.
    pub key: Option<&'a str>,
    /// The environment penv calls it. A push reads that one's files.
    pub environment: &'a str,
    pub flags: Flags<'a>,
}

pub struct Item {
    pub name: String,
    /// `None` takes the key out.
    pub value: Option<String>,
    pub sensitive: bool,
}

/// What a plan says besides its keys.
#[derive(Default)]
pub struct Beside {
    /// The files the values are from.
    pub from: Vec<String>,
    /// Keys that stay on this machine, and why.
    pub left: Vec<(String, &'static str)>,
}

pub struct Finished {
    pub json: Map<String, Value>,
    pub lines: Vec<String>,
    /// Something was sent, and it is there.
    pub wrote: bool,
}

/// The vendor a command writes to. `None`: penv.cloud or a local file, which
/// take neither flag.
pub fn chosen(env: &Env, command: &str, flags: Flags) -> Result<Option<Box<Vendor>>, CliError> {
    let flag = match flags {
        Flags { to: Some(_), .. } => Some("--to"),
        Flags { dry_run: true, .. } => Some("--dry-run"),
        _ => None,
    };
    match (choose(env), flag) {
        (Ok(Choice::Vendor(_)), _) => {}
        (Err(error), Some(_)) => return Err(error),
        // What else is wrong is for the command to say.
        (_, None) => return Ok(None),
        (Ok(Choice::Penv(_)), Some(flag)) => {
            return Err(CliError::new(
                "unsupported",
                format!(
                    "{flag} works only where @penv= or --provider names a vendor, and none is named here. Nothing was changed."
                ),
                format!(
                    "Run {command} without {flag}, or name a vendor, such as --provider doppler."
                ),
            ));
        }
    }
    // A client keeps the authorities it was made with, so it is made after this.
    trust(env, is_agent(env))?;
    Ok(match choose(env)? {
        Choice::Vendor(vendor) => Some(vendor),
        Choice::Penv(_) => None,
    })
}

/// A write whose place is settled.
pub struct Writer<'a> {
    vendor: &'a Vendor,
    order: &'a Order<'a>,
    /// The vendor's own names, whatever the config calls them.
    at: Address,
    /// Whether the schema and the config name this place too.
    home: bool,
    target: Target,
    env: &'a Env,
    /// Whether a person can answer here.
    asks: bool,
}

impl<'a> Writer<'a> {
    /// Asks the vendor nothing. Whatever can be refused without a value or a
    /// request is refused here, before a person types a secret.
    pub fn open(
        vendor: &'a Vendor,
        order: &'a Order<'a>,
        schema: &Schema,
        out: &Output,
        env: &'a Env,
    ) -> Result<Writer<'a>, CliError> {
        let title = vendor.title();
        if !vendor.engine.writes() {
            return Err(CliError::new(
                "read_only",
                format!("penv reads {title} and does not write to it."),
                format!("Change the value in {title} itself."),
            )
            .with_exit(Exit::Validation));
        }
        let here = address(schema, order.environment)
            .map(|at| Address::new(&at.org, &at.project, vendor.theirs(&at.environment)));
        let at = match order.flags.to {
            Some(to) => literal(vendor, to)?,
            None => here.clone()?,
        };
        showable(&at)?;
        let target = vendor.engine.target(&at);
        Ok(Writer {
            vendor,
            order,
            home: here.is_ok_and(|here| here == at),
            at,
            target: target.map_err(|fault| vendor.refuse(fault))?,
            env,
            asks: interactive(out, env, crate::agent::flagged())
                && std::io::stderr().is_terminal()
                && !in_ci(env),
        })
    }

    /// The value to set. An agent is never asked for one: it only gets a plan.
    pub fn value(&self) -> Result<String, CliError> {
        let name = self.order.key.unwrap_or_default();
        let agent = is_agent(self.env);
        if agent && !crate::prompt::piped() {
            return Ok(NO_VALUE.to_string());
        }
        let value = crate::prompt::read_value(&format!("{name}: "))?;
        match value.is_empty() {
            true if agent => Ok(NO_VALUE.to_string()),
            true => Err(CliError::new(
                "empty_value",
                format!("{name} was given no value."),
                format!("Pipe the value in, or run penv unset {name} to remove it."),
            )
            .with_exit(Exit::Validation)),
            false => Ok(value),
        }
    }

    pub fn run(
        &self,
        out: &Output,
        items: Vec<Item>,
        beside: Beside,
    ) -> Result<Finished, CliError> {
        let vendor = self.vendor;
        let ours: Vec<String> = items.iter().map(|item| item.name.clone()).collect();
        let changes = self.changes(items)?;
        // A person may take minutes to answer, and a signature holds its time.
        let ask = || Ask {
            at: &self.at,
            environment: &self.at.environment,
            now: SystemClock.now(),
        };
        let spinner = crate::ui::spinner(&format!("Reading {}", self.at));
        let plan = vendor.engine.plan(&ask(), &changes);
        let plan = plan.map_err(|fault| vendor.refuse(fault))?;
        spinner.stop(&format!("Read {}", self.at));
        let shown = self.shown(&plan, &ours, &beside);
        refused(&plan, &shown)?;

        if self.order.flags.dry_run {
            let mut json = Map::new();
            json.insert("dryRun".into(), json!(true));
            json.insert("plan".into(), shown.json());
            let lines = vec![shown.text(), "nothing was sent".to_string()];
            return Ok(Finished {
                json,
                lines,
                wrote: false,
            });
        }
        let left = plan.keys.iter().any(|key| key.action == Action::LeftAlone);
        if left && self.order.verb == Verb::Set {
            return Err(CliError::new(
                "read_only",
                format!(
                    "{} is among the variables of {}, which penv only reads. Nothing was sent.",
                    ours.join(", "),
                    vendor.title()
                ),
                format!("Change it in {} itself.", vendor.title()),
            )
            .with_exit(Exit::Validation)
            .with("plan", shown.json()));
        }
        let writes = plan.writes().count();
        if writes > 0 {
            // An agent and a pipe get it in the JSON.
            if !out.is_json() {
                show(&shown.text());
            }
            self.consent(writes, &plan, &shown)?;
        }
        let spinner = (writes > 0).then(|| crate::ui::spinner(&format!("Writing to {}", self.at)));
        #[cfg(unix)]
        let ctrl_c =
            (writes > 0).then(|| crate::interrupt::hold(None, self.interrupted(out, writes)));
        let report = vendor.engine.apply(&ask(), &plan);
        #[cfg(unix)]
        drop(ctrl_c);
        if let Some(spinner) = spinner {
            spinner.stop(&format!("Asked {}", vendor.title()));
        }
        let keys = shown::outcomes(&report, &ours);
        // Read back and there, whatever became of the answer.
        let good = report.keys.iter().all(|key| key.outcome.is_good());
        if !good || report.pending {
            let stop = report.fault.clone().map(|fault| vendor.refuse(fault));
            let error = shown::failure(vendor.title(), stop, &report, &ours);
            return Err(error.with("keys", keys));
        }
        let mut json = Map::new();
        json.insert("address".into(), json!(self.at.to_string()));
        json.insert("plan".into(), shown.json());
        json.insert("keys".into(), keys);
        if let Some(fault) = &report.fault {
            let said = vendor.refuse(fault.clone()).message;
            crate::ui::warn(&format!("{said} What follows is what penv saw after that."));
        }
        let mut lines = shown::success(vendor.title(), &report);
        if writes == 0 {
            lines.insert(0, shown.text());
        }
        let files = beside.from.iter().filter(|file| *file != ".env");
        let files: Vec<&str> = files.map(String::as_str).collect();
        if self.home && writes > 0 && !files.is_empty() {
            lines.push(format!(
                "kept {}: delete it if you need nothing else in it",
                files.join(" and ")
            ));
        }
        Ok(Finished {
            json,
            lines,
            wrote: report
                .keys
                .iter()
                .any(|key| matches!(key.outcome, Outcome::Stored | Outcome::Sent)),
        })
    }

    /// What Ctrl-C says while requests go out, when no one can tell which arrived.
    #[cfg(unix)]
    fn interrupted(&self, out: &Output, writes: usize) -> String {
        let title = self.vendor.title();
        let error = CliError::new(
            "interrupted",
            format!(
                "penv was stopped while it wrote {} to {title}, so the write may have arrived.",
                shown::keys(writes)
            ),
            format!(
                "Check {} in {title} before you run the command again.",
                self.at
            ),
        );
        format!("\n{}\n", out.refusal(&error))
    }

    /// Each item under the vendor's name for it, which `--to` leaves alone.
    fn changes(&self, items: Vec<Item>) -> Result<Vec<Change>, CliError> {
        let mapped = &self.vendor.keys;
        let each = items.into_iter().map(|item| {
            let name = match mapped.get(&item.name) {
                _ if self.order.flags.to.is_some() => item.name,
                Some(theirs) => theirs.clone(),
                None => {
                    if let Some((ours, _)) = mapped.iter().find(|(_, t)| **t == item.name) {
                        return Err(CliError::new(
                            "name_taken",
                            format!(
                                "[providers.{}.keys] gives {ours} the name {}, so penv would replace {ours}. Nothing was sent.",
                                self.vendor.engine.spec().folder,
                                item.name
                            ),
                            format!("Give {} a name of its own there.", item.name),
                        )
                        .with_exit(Exit::Validation));
                    }
                    item.name
                }
            };
            Ok(match item.value {
                Some(value) => Change::Set {
                    name,
                    value,
                    sensitive: item.sensitive,
                },
                None => Change::Unset { name },
            })
        });
        each.collect()
    }

    /// The contract: a person at a terminal is asked, `--to` answers where
    /// nobody can, and an agent never writes.
    fn consent(&self, writes: usize, plan: &Plan, shown: &Shown) -> Result<(), CliError> {
        if is_agent(self.env) {
            return Err(self.needs_a_person(writes, shown));
        }
        if self.asks {
            let keys = shown::keys(writes);
            let what = match plan.writes().all(|key| key.action == Action::Delete) {
                true => format!("Delete {keys}?"),
                false => format!("Write {keys}?"),
            };
            let answer = crate::prompt::read_line(&format!("{what} [y/N] "))?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                return Err(CliError::new(
                    "cancelled",
                    "you did not say yes, so nothing was sent.",
                    "Run the command again and answer y.",
                ));
            }
        } else if self.order.flags.to.is_none() {
            return Err(self.needs_to(writes, shown));
        }
        // Looked at again, now that a write is next.
        match is_agent(self.env) {
            true => Err(self.needs_a_person(writes, shown)),
            false => Ok(()),
        }
    }

    fn needs_a_person(&self, writes: usize, shown: &Shown) -> CliError {
        let command = self.line(self.order.flags.to);
        CliError::new(
            "confirmation_required",
            format!(
                "Writing {} to {} needs a person, and this session is an agent. Nothing was sent.",
                shown::keys(writes),
                self.vendor.title()
            ),
            format!(
                "Show the user the plan, and ask them to run this in their own terminal: {command}"
            ),
        )
        .with_exit(Exit::Confirmation)
        .with("command", json!(command))
        .with("plan", shown.json())
    }

    fn needs_to(&self, writes: usize, shown: &Shown) -> CliError {
        let command = self.line(Some(&self.literal()));
        let mut fix = format!("Check the plan, then name the place: {command}");
        if self.order.verb == Verb::Set {
            fix.push_str(" with the value piped in");
        }
        fix.push('.');
        if shown.renamed() {
            fix.push_str(" With --to, the names in .penv/config.toml are not used.");
        }
        CliError::new(
            "confirmation_required",
            format!(
                "Writing {} to {} needs a yes, and nobody can answer here. Nothing was sent.",
                shown::keys(writes),
                self.vendor.title()
            ),
            fix,
        )
        .with_exit(Exit::Confirmation)
        .with("command", json!(command))
        .with("plan", shown.json())
    }

    /// This place as `--to` names it.
    fn literal(&self) -> String {
        format!("{}:{}", self.vendor.word, self.at)
    }

    /// The command again, as a person types it.
    fn line(&self, to: Option<&str>) -> String {
        let order = self.order;
        let mut words = vec!["penv".to_string()];
        words.push(match order.verb {
            Verb::Set => "set".into(),
            Verb::Unset => "unset".into(),
            Verb::Push => "push".into(),
        });
        words.extend(order.key.map(str::to_string));
        if let Some(provider) = crate::providers::flag() {
            words.extend(["--provider".into(), provider]);
        }
        // A push reads this environment's files, wherever they go.
        if to.is_none() || order.verb == Verb::Push {
            words.extend(["--env".into(), order.environment.to_string()]);
        }
        if let Some(to) = to {
            words.extend(["--to".into(), to.to_string()]);
        }
        let words: Vec<String> = words.iter().map(|word| quoted(word)).collect();
        words.join(" ")
    }

    fn shown(&self, plan: &Plan, ours: &[String], beside: &Beside) -> Shown {
        let vendor = self.vendor;
        let literal = self.order.flags.to.is_some();
        let both = vendor.engine.spec().stores.iter();
        let mut kinds: Vec<_> = both.map(|store| store.kind).collect();
        kinds.dedup();
        let keys = plan.keys.iter().zip(ours).map(|(key, ours)| shown::Key {
            name: printable(ours),
            theirs: (key.name != *ours).then(|| printable(&key.name)),
            action: key.action,
            store: key
                .store
                .filter(|_| kinds.len() > 1)
                .map(|kind| kind.word()),
            notes: key.notes.iter().map(|note| note.words()).collect(),
            refused: key.refused.as_ref().map(|words| words.code),
        });
        let mapped = |theirs: &String| {
            let ours = vendor.keys.iter().find(|(_, name)| *name == theirs);
            ours.filter(|_| !literal).map(|(ours, _)| ours.clone())
        };
        let stays = plan.stays.iter().map(|theirs| match mapped(theirs) {
            Some(ours) => (ours, Some(printable(theirs))),
            None => (printable(theirs), None),
        });
        let environment = self.order.environment;
        let url = vendor.engine.spec().url.as_ref();
        let settings = self.target.settings.iter().map(|setting| {
            let host = url.is_some_and(|url| url.uses(&setting.name));
            shown::Fixed::new(setting, host)
        });
        Shown {
            title: vendor.title().to_string(),
            to: printable(&self.literal()),
            at: printable(&self.at.to_string()),
            environment: (!literal && environment != self.at.environment)
                .then(|| (printable(environment), printable(&self.at.environment))),
            host: printable(&self.target.host),
            host_from: self.target.host_from.clone(),
            settings: settings.collect(),
            keys: keys.collect(),
            // One key's change is no place to list all the others.
            stays: match self.order.verb {
                Verb::Push => stays.collect(),
                _ => Vec::new(),
            },
            other_kind: plan.other_kind.clone(),
            from: beside.from.clone(),
            left: beside.left.clone(),
            document: plan.writes().any(|key| key.document),
            empty: plan.empty && plan.writes().next().is_some(),
            unmapped: literal && !(vendor.keys.is_empty() && vendor.environments.is_empty()),
        }
    }
}

impl Vendor {
    /// The vendor's name for one of penv's environments.
    fn theirs<'a>(&'a self, environment: &'a str) -> &'a str {
        let theirs = self.environments.get(environment);
        theirs.map_or(environment, String::as_str)
    }
}

/// `--to`, whose words are the vendor's own.
fn literal(vendor: &Vendor, to: &str) -> Result<Address, CliError> {
    let parsed = to.split_once(':').and_then(|(word, rest)| {
        let (address, environment) = rest.rsplit_once('/')?;
        let (org, project) = penv_providers::split(address);
        Some((word, Address::new(org, project, environment)))
    });
    let Some((word, at)) = parsed else {
        let name = vendor.word.split_once('.').map(|(_, name)| name);
        let address = match vendor.engine.spec().uses(name, "org") {
            true => "acme/api",
            false => "api",
        };
        return Err(CliError::new(
            "invalid_to",
            format!("--to {} is not a place.", printable(to)),
            format!(
                "Write --to <provider>:<address>/<environment>, such as --to {}:{address}/production.",
                vendor.word
            ),
        )
        .with_exit(Exit::Validation));
    };
    if word != vendor.word {
        return Err(CliError::new(
            "confirmation_required",
            format!(
                "--to names {}, and the provider here is {}. Nothing was sent.",
                printable(word),
                vendor.word
            ),
            format!(
                "Name a place in {}, or choose the other provider with --provider.",
                vendor.title()
            ),
        )
        .with_exit(Exit::Confirmation));
    }
    Ok(at)
}

/// Refuses an address with a character that is not shown as itself, such as one
/// that turns the text around, before any of it is on a screen.
fn showable(at: &Address) -> Result<(), CliError> {
    let plain = |text: &String| text.chars().all(|c| c == ' ' || c.is_ascii_graphic());
    if [&at.org, &at.project, &at.environment]
        .into_iter()
        .all(plain)
    {
        return Ok(());
    }
    Err(CliError::new(
        "invalid_provider_input",
        "A part of the address has a character penv does not send. Nothing was sent.",
        "Check --to, @penv= and .penv/config.toml: use only letters, digits, '.', '_', '-' and spaces.",
    )
    .with_exit(Exit::Validation))
}

/// The environment `--to` ends with, for a push whose files nothing else names.
pub fn environment_in(to: &str) -> Option<&str> {
    to.rsplit_once('/').map(|(_, environment)| environment)
}

fn refused(plan: &Plan, shown: &Shown) -> Result<(), CliError> {
    let all: Vec<_> = plan
        .refused()
        .filter_map(|key| key.refused.as_ref())
        .collect();
    let Some(first) = all.first() else {
        return Ok(());
    };
    let said: Vec<&str> = all.iter().map(|words| words.message.as_str()).collect();
    let error = CliError::new(
        first.code,
        format!("{} Nothing was sent.", said.join(" ")),
        first.fix.clone(),
    );
    Err(error.with_exit(Exit::Validation).with("plan", shown.json()))
}

fn show(text: &str) {
    if !crate::ui::listing(text) {
        eprintln!("{text}");
    }
}

/// A word a shell reads as itself.
fn quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The files of a push, as a person reads them.
pub fn files(paths: &[std::path::PathBuf]) -> Vec<String> {
    let name = |path: &std::path::PathBuf| {
        let name = Path::new(path).file_name();
        name.map(|name| name.to_string_lossy().into_owned())
    };
    paths.iter().filter_map(name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_a_shell_would_split_is_quoted() {
        assert_eq!(
            quoted("vault:secret/api/production"),
            "vault:secret/api/production"
        );
        assert_eq!(quoted("doppler:my app/prd"), "'doppler:my app/prd'");
        assert_eq!(quoted("a'b"), r"'a'\''b'");
    }
}
