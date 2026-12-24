//! What `Run` asks of the machine. The binary starts programs; this crate
//! never does.

use std::fmt;

use crate::provider::Words;
use crate::spec::{Call, Spec, Store};
use crate::template::{Part, Slot, Template};

/// Starts one program, waits for it and hands over its output. An
/// implementation starts only what a person allowed, passes no variable but the
/// ones it is given, and ends every process the program leaves behind.
pub trait Programs {
    fn run(&self, program: &Program) -> Result<Finished, NotStarted>;
}

#[derive(Clone)]
pub struct Program {
    /// The word after `@penv=`, whose approval covers the program.
    pub provider: String,
    /// The program's name, never a path.
    pub name: String,
    pub args: Vec<String>,
    /// The declared variables, by the names the program knows. No other is passed.
    pub env: Vec<(String, String)>,
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Finished {
    /// `None`: a signal or the time limit ended it.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    /// The output went past [`crate::MAX_BODY`], or something the program
    /// started still held it open, so `stdout` may not be all of it.
    pub cut: bool,
}

impl fmt::Debug for Finished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finished")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

/// Nothing ran. The words say why, such as `program_not_allowed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotStarted(pub Words);

/// A machine where no program may start.
pub struct NoPrograms;

impl Programs for NoPrograms {
    fn run(&self, program: &Program) -> Result<Finished, NotStarted> {
        Err(NotStarted(Words {
            code: "unsupported",
            message: format!(
                "{} is read with the program {}, and penv starts no program here. Nothing ran.",
                program.provider, program.name
            ),
            fix: "Use a provider that is read over https.".into(),
        }))
    }
}

/// What a file starts, for a person to read before allowing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Starts {
    pub name: String,
    /// With `<project>` where that part of the address goes.
    pub args: Vec<String>,
    /// The variables it is given.
    pub gets: Vec<String>,
}

impl Spec {
    /// `None`: the file's Reads are requests.
    pub fn starts(&self) -> Option<Starts> {
        let mut steps = self.stores.iter().flat_map(Store::steps);
        let words = steps.find_map(|step| match &step.call {
            Call::Program(words) => Some(words),
            Call::Http(_) => None,
        })?;
        let mut words = words.iter().map(shown);
        Some(Starts {
            name: words.next()?,
            args: words.collect(),
            gets: self.vars().map(|var| var.env.clone()).collect(),
        })
    }
}

fn shown(word: &Template) -> String {
    let parts = word.parts().iter().map(|part| match part {
        Part::Text(text) => text.clone(),
        Part::Name(raw) => format!("<{}>", Slot::of(raw).name),
    });
    parts.collect()
}
