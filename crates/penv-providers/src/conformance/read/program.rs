//! Replays a case of a file with `Run`. Nothing is started.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use penv_cloud::{Address, EnvBody};
use serde_json::{Value, json};

use super::super::canaries::escaped;
use super::super::{EXPECT_READ, STARTED, UNKNOWN};
use super::{Replay, Runner};
use crate::case::{Case, Expect, Started};
use crate::diagnostic::Diagnostic;
use crate::program::{Finished, NotStarted, Program, Programs};
use crate::provider::{Host, Kind, Words};

/// The case whose keys prove the read.
const READ: &str = "read";

/// Hands each program the next recorded output, and remembers what was asked.
struct Outputs {
    answers: Vec<Finished>,
    asked: RefCell<Vec<Program>>,
}

impl Outputs {
    fn new(answers: Vec<Finished>) -> Rc<Outputs> {
        Rc::new(Outputs {
            answers,
            asked: RefCell::default(),
        })
    }

    fn count(&self) -> usize {
        self.asked.borrow().len()
    }
}

impl Programs for Outputs {
    fn run(&self, program: &Program) -> Result<Finished, NotStarted> {
        let mut asked = self.asked.borrow_mut();
        asked.push(program.clone());
        self.answers.get(asked.len() - 1).cloned().ok_or_else(|| {
            NotStarted(Words {
                code: "program_not_allowed",
                message: "The case records no more programs.".into(),
                fix: "Record it as another [[Exchange]].".into(),
            })
        })
    }
}

fn finished(code: Option<i32>, stdout: &str) -> Finished {
    Finished {
        code,
        stdout: stdout.as_bytes().to_vec(),
        cut: false,
    }
}

impl Runner<'_> {
    fn machine(&self, programs: Rc<Outputs>) -> Host {
        Host {
            programs,
            ..self.host(Replay::new(Vec::new()))
        }
    }

    pub(super) fn started(&self, name: &str, role: &str, case: &Case) -> Vec<Diagnostic> {
        let file = format!("cases/{name}.toml");
        let invalid = |at, message: String, fix: &str| {
            Diagnostic::new(&file, at, "case_invalid", message, fix)
        };
        let mut found = Vec::new();
        for exchange in &case.exchanges {
            found.push(invalid(
                exchange.at,
                "This provider starts a program, and the exchange is a request.".into(),
                "Write Run, Env, Exit and Response.",
            ));
        }
        let expected = match &case.expect {
            Expect::Values(_) => EXPECT_READ,
            Expect::Outcome(kind) => kind.word(),
            Expect::Written(_) => {
                return vec![invalid(
                    case.expect_at,
                    "This provider starts a program, which only reads.".into(),
                    "Remove the case, or its Set and Unset.",
                )];
            }
        };
        let mut known = STARTED.iter().chain([&UNKNOWN]);
        if let Some((_, allowed)) = known.find(|(required, _)| *required == role)
            && !allowed.contains(&expected)
        {
            found.push(invalid(
                case.expect_at,
                format!("{name} expects {expected}."),
                &format!("{name} expects one of: {}.", allowed.join(", ")),
            ));
        }
        let empty = matches!(&case.expect, Expect::Values(wanted) if wanted.values.is_empty());
        if role == READ && empty {
            found.push(invalid(
                case.expect_at,
                "read expects no key, so nothing proves one is found.".into(),
                "Write Values = [\"KEY\"], with {{ fake.KEY }} in a response.",
            ));
        }

        let render = |s: &Started| self.canaries.render(&s.response, escaped);
        let answers: Vec<_> = case
            .started
            .iter()
            .map(|started| finished(Some(started.exit.into()), &render(started)))
            .collect();
        let bodies: Vec<Value> = answers
            .iter()
            .map(|answer| serde_json::from_slice(&answer.stdout).unwrap_or(Value::Null))
            .collect();
        for (started, body) in case.started.iter().zip(&bodies) {
            if started.exit == 0 && *body == Value::Null {
                found.push(invalid(
                    started.at,
                    "The response of a program that ended well is not JSON.".into(),
                    "Copy the documented output, with {{ fake.KEY }} for each value.",
                ));
            }
        }

        let outputs = Outputs::new(answers);
        let product = case.name.as_deref();
        let at = case.address(self.spec.uses(product, "org"));
        let result = self.read(product, &at, self.machine(outputs.clone()));
        let strict = matches!(case.expect, Expect::Values(_));
        found.extend(self.asked(&file, case, &outputs.asked.borrow(), strict));
        found.extend(self.unlisted(&file, case, &result));
        match (&case.expect, &result) {
            (Expect::Values(wanted), Ok(body)) => {
                found.extend(self.values(&file, case, &at, wanted, &bodies, body));
                found.extend(self.skipped(&file, case, body, &wanted.skipped));
                if role == READ {
                    found.extend(self.aimed(product, &at, &outputs, body));
                }
            }
            (Expect::Outcome(kind), Err(fault)) if fault.kind == *kind => {}
            (Expect::Values(_) | Expect::Outcome(_), Err(fault)) => {
                found.push(self.outcome(fault, expected));
            }
            (Expect::Outcome(_), Ok(_)) => found.push(
                Diagnostic::new(
                    &file,
                    case.expect_at,
                    "outcome_mismatch",
                    format!("The read worked, and the case expects {expected}."),
                    "Correct the case's Exit, Response or Outcome.",
                )
                .evidence(json!({"wanted": expected, "got": EXPECT_READ})),
            ),
            (Expect::Written(_), _) => {}
        }
        if let Err(fault) = &result
            && self.leaks(fault)
        {
            found.push(self.leak("", "An error shows a value."));
        }
        found.into_iter().map(|d| d.case(name)).collect()
    }

    /// Each program the read asked for, against the one the case records.
    fn asked(&self, file: &str, case: &Case, asked: &[Program], strict: bool) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let field = |word: &str| {
            let step = self.spec.stores.iter().flat_map(|store| &store.reads);
            let step = step.map(|read| read.step.field.as_str()).next();
            format!("{}.{word}", step.unwrap_or_default())
        };
        for (i, program) in asked.iter().enumerate() {
            let run: Vec<_> = [&program.name].into_iter().chain(&program.args).collect();
            let hidden = |text: &String| self.canaries.hide(text);
            let shown: Vec<_> = run.iter().map(|word| hidden(word)).collect();
            if run.iter().any(|word| self.canaries.leaked(word)) {
                found.push(self.leak(
                    &field("Run"),
                    "A value stands in an argument, and other programs can see arguments.",
                ));
            }
            let Some(started) = case.started.get(i) else {
                let message = "The read starts a program the case does not record.".into();
                let fix = "Record it as an [[Exchange]] with Run.".into();
                found.push(
                    self.in_spec(&field("Run"), "request_mismatch", message, fix)
                        .evidence(json!({"sent": shown})),
                );
                continue;
            };
            if !run.iter().copied().eq(&started.run) {
                let wanted: Vec<_> = started.run.iter().map(hidden).collect();
                let message = "The program is not the one the case records.".into();
                let fix = "Make Run match the vendor's docs.".into();
                found.push(
                    self.in_spec(&field("Run"), "request_mismatch", message, fix)
                        .evidence(json!({"field": "run", "wanted": wanted, "sent": shown})),
                );
            }
            let mut env: BTreeMap<&str, &str> = program
                .env
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            for (name, template, at) in &started.env {
                let sent = env.remove(name.as_str());
                let wanted = self.canaries.render(template, str::to_string);
                if sent != Some(wanted.as_str()) {
                    found.push(Diagnostic::new(
                        file,
                        *at,
                        "request_mismatch",
                        format!("{name} is not what the program is given."),
                        "Write {{ fake.<name> }}, with its name under Credential or Setting.",
                    ));
                }
            }
            if strict {
                found.extend(env.keys().map(|name| {
                    Diagnostic::new(
                        file,
                        started.at,
                        "request_mismatch",
                        format!("The program is given {name}, and the case does not record it."),
                        format!("Add {name} to this exchange's Env."),
                    )
                }));
            }
        }
        if let Some(started) = case.started.get(asked.len()) {
            found.push(Diagnostic::new(
                file,
                started.at,
                "request_mismatch",
                format!("Program {} of the case was never started.", asked.len() + 1),
                "Remove the exchange.",
            ));
        }
        found
    }

    /// The same output at another address must not be the same read.
    fn aimed(
        &self,
        name: Option<&str>,
        at: &Address,
        first: &Outputs,
        read: &EnvBody,
    ) -> Vec<Diagnostic> {
        let args = |outputs: &Outputs| -> Vec<_> {
            let asked = outputs.asked.borrow();
            asked.iter().map(|program| program.args.clone()).collect()
        };
        let keys = |body: &EnvBody| -> Vec<_> {
            let keys = body.keys.iter();
            keys.map(|key| (key.name.clone(), key.value.clone()))
                .collect()
        };
        let mut found = Vec::new();
        for part in ["project", "environment"] {
            let mut other = at.clone();
            match part {
                "project" => other.project.push('2'),
                _ => other.environment.push('2'),
            }
            let outputs = Outputs::new(first.answers.clone());
            let result = self.read(name, &other, self.machine(outputs.clone()));
            let same = result.is_ok_and(|body| keys(&body) == keys(read));
            if same && args(&outputs) == args(first) {
                found.push(self.in_spec(
                    "Read.0.Run",
                    "address_ignored",
                    format!("Another {part} starts the same program and reads the same keys."),
                    format!("Put {{{{ {part} }}}} where the program chooses what to return."),
                ));
            }
        }
        found
    }

    /// The rules every provider with a program keeps.
    pub(super) fn program_rules(&self, name: Option<&str>) -> Vec<Vec<Diagnostic>> {
        let org = if self.spec.uses(name, "org") {
            "acme"
        } else {
            ""
        };
        let at = Address::new(org, "api", "production");
        let echo: Vec<_> = self.canaries.values.values().cloned().collect();
        let echo = json!({"message": echo, "raw": echo.join(" ")}).to_string();
        let unmapped = (1..=255)
            .rev()
            .find(|code: &i32| !self.spec.errors.contains_key(&code.to_string()));
        let cut = Finished {
            cut: true,
            ..finished(Some(0), "{}")
        };

        let mut checks = Vec::new();
        for (rule, output, kind) in [
            (
                "malformed_json",
                Some(finished(Some(0), "{\"cut\":")),
                Some(Kind::InvalidResponse),
            ),
            ("output_cut", Some(cut), Some(Kind::InvalidResponse)),
            (
                "program_failed",
                Some(finished(unmapped, &echo)),
                Some(Kind::ProgramFailed),
            ),
            (
                "program_killed",
                Some(finished(None, &echo)),
                Some(Kind::Unavailable),
            ),
            ("program_not_started", None, Some(Kind::Invalid)),
            ("leak_in_answer", Some(finished(Some(0), &echo)), None),
        ] {
            let outputs = Outputs::new(output.into_iter().collect());
            let result = self.read(name, &at, self.machine(outputs.clone()));
            checks.push(self.verdict(rule, result, outputs.count(), kind, 1));
        }

        let mut env = self.canaries.env(self.spec);
        for var in &self.spec.credentials {
            env.remove(&var.env);
        }
        let flag = |part: &str| {
            let mut at = at.clone();
            match part {
                "project" => at.project = "-x".into(),
                _ => at.environment = String::new(),
            }
            at
        };
        for (rule, at, env, withheld, kind) in [
            (
                "no_credential",
                at.clone(),
                Some(env),
                false,
                Kind::NoCredential,
            ),
            ("withheld", at.clone(), None, true, Kind::NoCredential),
            (
                "flag_in_address",
                flag("project"),
                None,
                false,
                Kind::Invalid,
            ),
            (
                "empty_address_part",
                flag("environment"),
                None,
                false,
                Kind::Invalid,
            ),
        ] {
            let outputs = Outputs::new(vec![finished(Some(0), "{}")]);
            let mut host = self.machine(outputs.clone());
            host.withheld = withheld;
            if let Some(env) = env {
                host.env = Rc::new(env);
            }
            let result = self.read(name, &at, host);
            checks.push(self.verdict(rule, result, outputs.count(), Some(kind), 0));
        }
        checks
    }
}
