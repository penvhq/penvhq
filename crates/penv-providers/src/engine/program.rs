//! One `Run` step.

use serde_json::Value;

use super::setup::Session;
use super::{Fallible, Stop, fill, parse};
use crate::program::{NotStarted, Program};
use crate::provider::{Kind, MAX_BODY, TIMEOUT};
use crate::spec::Step;
use crate::template::{Part, Template};

impl Session<'_> {
    /// The program's output as JSON. `words` are its name and arguments.
    pub(super) fn run(&self, step: &Step, words: &[Template]) -> Fallible<Value> {
        let field = format!("{}.Run", step.field);
        let mut words = words.iter().map(|word| self.word(word, &field));
        let name = words.next().transpose()?.unwrap_or_default();
        let env = self.of.spec.vars().filter_map(|var| {
            let value = self.given.get(&var.name)?;
            Some((var.env.clone(), value.clone()))
        });
        let program = Program {
            provider: self.of.spec.provider(self.of.name.as_deref()),
            name: name.clone(),
            args: words.collect::<Fallible<_>>()?,
            env: env.collect(),
        };
        let finished = self.of.host.programs.run(&program);
        let finished = finished.map_err(|NotStarted(words)| Stop {
            code: Some(words.code),
            ..Stop::new(Kind::Invalid, &field).because(words.message, words.fix)
        })?;
        if finished.cut || finished.stdout.len() > MAX_BODY {
            let most = MAX_BODY / 1024 / 1024;
            return Err(Stop::shape(
                field,
                format!(
                    "{name} wrote more than {most} MB, or left its output open after it ended, so penv does not use it."
                ),
            ));
        }
        // What the program wrote may hold a value, so no refusal quotes it.
        let why = format!(
            "Run {name} yourself to see why. Its text may hold a value, so penv does not show it."
        );
        match finished.code {
            Some(0) => {}
            Some(code) => {
                return Err(match self.of.spec.errors.get(&code.to_string()) {
                    Some(kind) => Stop::new(*kind, field),
                    None => Stop::new(Kind::ProgramFailed, field)
                        .because(format!("{name} ended with exit code {code}."), why),
                });
            }
            None => {
                let most = TIMEOUT.as_secs();
                return Err(Stop::new(Kind::Unavailable, field).because(
                    format!("{name} did not finish in {most} seconds, or a signal ended it."),
                    why,
                ));
            }
        }
        let answer = parse::json(&finished.stdout)
            .map_err(|why| Stop::shape(&field, format!("What {name} wrote {why}.")))?;
        self.checked(step, &answer)?;
        Ok(answer)
    }

    /// One argument. What the address or a setting puts first cannot turn it
    /// into a flag.
    fn word(&self, word: &Template, field: &str) -> Fallible<String> {
        let text = fill::text(word, &self.names, field)?;
        let placed = matches!(word.parts().first(), Some(Part::Name(_)));
        if text.is_empty() || (placed && text.starts_with('-')) {
            return Err(Stop::new(Kind::Invalid, field).because(
                "An argument would be empty, or be read as a flag. Nothing ran.",
                "Start each part of the address, and each setting, with a letter or digit.",
            ));
        }
        Ok(text)
    }
}
