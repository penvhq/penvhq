//! The programs a provider's `Run` starts. A person allows the exact file once
//! per machine, and its hash is checked before every start.

use std::rc::Rc;
use std::time::Duration;

use penv_cloud::{Keychain, NoKeychain};
use penv_providers::{Finished, NotStarted, Program, Programs, TIMEOUT, Words};

use crate::env::Env;
use crate::error::{CliError, Exit};

mod approval;
mod find;
mod pinned;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod start;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tree;

pub use approval::{Approval, Described, Status, approve, describe, forget, keychain, status};
pub use find::{Found, find, repository};
pub use pinned::{PINS, Pinned};

enum Allowed {
    /// By a person, on this machine.
    Kept(Rc<dyn Keychain>),
    /// By the CI job's own environment.
    Pinned(Pinned),
}

/// Starts allowed programs, one at a time.
pub struct Runner {
    allowed: Allowed,
    /// The person's `LANG`, the one variable of theirs a program is given.
    lang: Option<String>,
    pub limit: Duration,
}

impl Runner {
    pub fn new(approvals: Rc<dyn Keychain>, lang: Option<String>) -> Runner {
        Runner::with(Allowed::Kept(approvals), lang)
    }

    pub fn pinned(pinned: Pinned, lang: Option<String>) -> Runner {
        Runner::with(Allowed::Pinned(pinned), lang)
    }

    /// The runner for this session. `title` is the vendor's name.
    pub fn here(title: &str, env: &Env) -> Runner {
        let lang = env.get("LANG").map(str::to_string);
        let pinned = Pinned::here(title, env);
        let ci = crate::agent::in_ci(env) && !crate::agent::is_agent(env);
        if ci && !pinned.pins.is_empty() {
            return Runner::pinned(pinned, lang);
        }
        match keychain() {
            Some(store) => Runner::new(Rc::new(store), lang),
            None if ci => Runner::pinned(pinned, lang),
            None => Runner::new(Rc::new(NoKeychain), lang),
        }
    }

    fn with(allowed: Allowed, lang: Option<String>) -> Runner {
        Runner {
            allowed,
            lang,
            limit: TIMEOUT,
        }
    }

    fn approval(&self, provider: &str, name: &str) -> Result<Approval, CliError> {
        match &self.allowed {
            Allowed::Kept(store) => approval::needed(&**store, provider, name),
            Allowed::Pinned(pinned) => pinned.approval(provider, name),
        }
    }

    /// Whether the program may start, and why not. It starts nothing.
    pub fn check(&self, provider: &str, name: &str) -> Result<Approval, CliError> {
        supported()?;
        let approval = self.approval(provider, name)?;
        find::allowed(&approval, provider)?;
        Ok(approval)
    }

    fn start(&self, program: &Program) -> Result<Finished, CliError> {
        supported()?;
        let approval = self.approval(&program.provider, &program.name)?;
        let file = find::allowed(&approval, &program.provider)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            start::run(&file, program, self.lang.as_deref(), self.limit).map_err(|error| {
                refused(
                    "program_not_started",
                    format!("{} did not start: {}.", file.shown(), error.kind()),
                    format!(
                        "Run {} yourself. It may be built for another computer.",
                        program.name
                    ),
                )
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (file, &self.lang);
            unreachable!("supported() refused")
        }
    }
}

impl Programs for Runner {
    fn run(&self, program: &Program) -> Result<Finished, NotStarted> {
        self.start(program).map_err(|error| {
            NotStarted(Words {
                code: error.code,
                message: error.message,
                fix: error.fix,
            })
        })
    }
}

fn refused(code: &'static str, message: String, fix: impl Into<String>) -> CliError {
    CliError::new(code, message, fix).with_exit(Exit::Validation)
}

/// Programs run on macOS and Linux.
fn supported() -> Result<(), CliError> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        return Ok(());
    }
    Err(refused(
        "unsupported",
        "penv starts a provider's program on macOS and Linux only. Nothing ran.".into(),
        "Use a provider that is read over https.",
    ))
}
